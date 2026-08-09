"""Source-disclosure ledger — cumulative unique-byte budget for source slices (sub-increment 2e-i).

This is the security core of ``get_source_slice``: it guarantees that no sequence of disclosure plans
and slice fetches can stitch an asset back together (doc 09 MCP-AI-013, sec. 8.3; doc 11 VAL-037). The
ledger charges **unique** bytes (overlaps merge) per ``(principal, content_family)`` against a hard
budget derived from the immutable asset size ``N``:

    default = max(0, min(64 KiB, floor(0.10 * N), N - 1))
    hard    = max(0, min(256 KiB, floor(0.20 * N), N - 1))

so a tiny asset discloses zero bytes and the budget never reaches ``N``. Within a running process the
committed charge never resets across plans, grant reissue, reanalysis of the same content, or aliases.
A plan reserves allowed intervals provisionally; a slice fetch durably commits its interval *before*
text is serialized; cancel/expiry release only uncommitted reservations. The ledger operates on
server-resolved byte spans only; anchor resolution (server-issued anchor -> span) and the artifact bytes
belong to the slice service (2e-ii).

**Durable persistence (phase I4).** When constructed with a :class:`DisclosureJournal` the committed
charge is restored at startup and written to a sealed, crash-safe, AES-GCM-authenticated snapshot before
each slice is serialized, so a *process restart* no longer resets the budget (VAL-037). A tampered/corrupt
snapshot fails closed (the server refuses to start). Rollback by a filesystem-level attacker (out of the
model-adversary threat model, which has no filesystem access) would additionally require an external
monotonic anchor — see :mod:`bundleInspector.mcp_server.privileged.disclosure_journal`.
"""

from __future__ import annotations

import hashlib
import json
import secrets
from dataclasses import dataclass, field

from bundleInspector.core.source_limits import (
    SOURCE_DISCLOSURE_CANDIDATES_MAX,
    SOURCE_DISCLOSURE_DEFAULT_CAP_BYTES,
    SOURCE_DISCLOSURE_DEFAULT_OUTSTANDING_PLANS,
    SOURCE_DISCLOSURE_DEFAULT_PLAN_TTL_SECONDS,
    SOURCE_DISCLOSURE_HARD_CAP_BYTES,
    SOURCE_DISCLOSURE_HARD_OUTSTANDING_PLANS,
    SOURCE_DISCLOSURE_HARD_PLAN_TTL_SECONDS,
    source_disclosure_budget,
)
from bundleInspector.mcp_server.privileged.disclosure_journal import DisclosureJournal

__all__ = [
    "DEFAULT_PLAN_TTL_SECONDS",
    "MAX_PLAN_TTL_SECONDS",
    "PER_CALL_MAX_BYTES",
    "CancelResult",
    "DisclosureBudgetState",
    "DisclosureError",
    "DisclosurePlanResult",
    "RejectedCandidate",
    "ReservedItem",
    "SourceDisclosureLedger",
    "disclosure_budget",
]

_DEFAULT_CAP = SOURCE_DISCLOSURE_DEFAULT_CAP_BYTES
_HARD_CAP = SOURCE_DISCLOSURE_HARD_CAP_BYTES
PER_CALL_MAX_BYTES = 16 * 1024
DEFAULT_PLAN_TTL_SECONDS = SOURCE_DISCLOSURE_DEFAULT_PLAN_TTL_SECONDS
MAX_PLAN_TTL_SECONDS = SOURCE_DISCLOSURE_HARD_PLAN_TTL_SECONDS
_DEFAULT_MAX_OUTSTANDING = SOURCE_DISCLOSURE_DEFAULT_OUTSTANDING_PLANS
_HARD_MAX_OUTSTANDING = SOURCE_DISCLOSURE_HARD_OUTSTANDING_PLANS
_MAX_CANDIDATES = SOURCE_DISCLOSURE_CANDIDATES_MAX
_PLAN_ID_COLLISION_ATTEMPTS = 4
# One runtime instance is normally principal-scoped. Keep the check principal-aware as defense in
# depth for direct/test embeddings that share a ledger across principals.
_MAX_LIVE_PLAN_IDENTITIES = 256

_Interval = tuple[int, int]
_Key = tuple[str, str]


class DisclosureError(ValueError):
    """Stable error for an invalid, exhausted, or unknown disclosure request."""


def disclosure_budget(n_bytes: int, *, hard: bool = False) -> int:
    """The hard unique-byte budget for an asset of ``n_bytes`` immutable bytes."""
    if n_bytes < 0:
        raise DisclosureError("asset size must be non-negative")
    return source_disclosure_budget(n_bytes, hard=hard)


def _merge(intervals: list[_Interval]) -> list[_Interval]:
    merged: list[list[int]] = []
    for start, end in sorted(intervals):
        if start >= end:
            continue
        if merged and start <= merged[-1][1]:
            merged[-1][1] = max(merged[-1][1], end)
        else:
            merged.append([start, end])
    return [(start, end) for start, end in merged]


def _unique_bytes(intervals: list[_Interval]) -> int:
    return sum(end - start for start, end in _merge(intervals))


def _bounded_merge(intervals: list[_Interval], *, limit: int) -> list[_Interval]:
    """Return the exact interval union as non-overlapping chunks no larger than ``limit``.

    Splits occur only at an input endpoint. Source-slice candidates are already cut on UTF-8
    boundaries, so this preserves that boundary invariant while preventing an overlap/adjacency merge
    from creating an oversized fetch item.
    """
    if limit < 1:
        raise DisclosureError("disclosure item limit must be positive")
    bounded: list[_Interval] = []
    current: _Interval | None = None
    for start, end in sorted(intervals):
        if start >= end:
            continue
        if end - start > limit:
            raise DisclosureError("disclosure candidate exceeds the per-call limit")
        if current is None:
            current = (start, end)
            continue
        current_start, current_end = current
        if start > current_end:
            bounded.append(current)
            current = (start, end)
            continue
        union_end = max(current_end, end)
        if union_end - current_start <= limit:
            current = (current_start, union_end)
            continue
        bounded.append(current)
        current = (current_end, union_end)
    if current is not None:
        bounded.append(current)
    return bounded


@dataclass(frozen=True)
class ReservedItem:
    item_id: str
    anchor_refs: tuple[str, ...]
    start: int
    end: int

    @property
    def byte_length(self) -> int:
        return self.end - self.start


@dataclass(frozen=True)
class RejectedCandidate:
    anchor_ref: str
    reason: str


@dataclass(frozen=True)
class DisclosurePlanResult:
    """One plan plus budget state for its principal/content family.

    ``reserved_bytes`` is the unique union of this plan's uncommitted items. It is deliberately
    plan-local and can overlap globally committed or live-reserved intervals. ``remaining_bytes``
    is the authoritative global remainder after the ledger unions all committed and live-reserved
    intervals for the family.
    """

    plan_id: str
    principal_id: str
    content_family: str
    total_bytes: int
    budget_bytes: int
    committed_bytes: int
    reserved_bytes: int
    remaining_bytes: int
    items: tuple[ReservedItem, ...]
    rejected: tuple[RejectedCandidate, ...]
    expiry_epoch_seconds: int


@dataclass(frozen=True)
class CancelResult:
    """Plan-local cancellation accounting, not a global budget delta or total."""

    plan_id: str
    released_uncommitted_bytes: int
    retained_committed_bytes: int


@dataclass(frozen=True)
class DisclosureBudgetState:
    budget_bytes: int
    committed_bytes: int
    charged_bytes: int
    remaining_bytes: int


@dataclass
class _Plan:
    plan_id: str
    key: _Key
    signature: str
    idempotency_digest: str
    reserved: dict[str, _Interval]
    anchor_refs: dict[str, tuple[str, ...]]
    rejected: tuple[RejectedCandidate, ...]
    expiry: int
    committed_items: set[str] = field(default_factory=set)


@dataclass(frozen=True)
class _PlanPublicationGuard:
    plan_id: str
    _token: object


class SourceDisclosureLedger:
    """Cumulative-unique-byte disclosure ledger for one grant.

    ``hard`` selects the hard budget/limits. When a :class:`DisclosureJournal` is supplied the committed
    charge is **durable and restart-surviving**: it is restored at construction and each commit is written
    to the sealed snapshot *before* the caller serializes the slice text, so a process restart cannot
    reset the budget (VAL-037). Without a journal the ledger is in-memory only (process lifetime). The
    reconstruction invariant holds either way: committed unique bytes per key never exceed the budget,
    which is strictly less than the asset size.
    """

    def __init__(self, *, hard: bool = False, journal: DisclosureJournal | None = None) -> None:
        self._hard = hard
        self._committed: dict[_Key, list[_Interval]] = {}
        self._plans: dict[str, _Plan] = {}
        self._pending_publications: dict[str, object] = {}
        self._canceled_idempotency: dict[tuple[_Key, str], tuple[str, int]] = {}
        self._terminal_plan_ids: dict[str, int] = {}
        self._total_bytes: dict[_Key, int] = {}
        self._journal = journal
        if journal is not None:
            restored = journal.load()  # JournalTamperError (fail-closed) propagates: refuse to serve
            self._committed = {key: _merge(intervals) for key, intervals in restored.committed.items()}
            self._total_bytes = dict(restored.totals)

    # -- budget accounting ---------------------------------------------------------------------

    def committed_bytes(self, principal_id: str, content_family: str) -> int:
        self._assert_active()
        return _unique_bytes(self._committed.get((principal_id, content_family), []))

    def budget_state(
        self,
        principal_id: str,
        content_family: str,
        *,
        now: int,
    ) -> DisclosureBudgetState:
        self._assert_active()
        self._sweep(now)
        key = (principal_id, content_family)
        total = self._total_bytes.get(key)
        if total is None:
            raise DisclosureError("disclosure content family is unknown")
        budget = disclosure_budget(total, hard=self._hard)
        committed = self.committed_bytes(*key)
        charged = _unique_bytes(self._charged(key, now))
        return DisclosureBudgetState(
            budget_bytes=budget,
            committed_bytes=committed,
            charged_bytes=charged,
            remaining_bytes=max(0, budget - charged),
        )

    def _reserved_intervals(self, key: _Key, now: int, *, exclude: str | None = None) -> list[_Interval]:
        intervals: list[_Interval] = []
        for plan in self._plans.values():
            if plan.key != key or plan.plan_id == exclude or plan.expiry <= now:
                continue
            intervals.extend(
                interval for item_id, interval in plan.reserved.items() if item_id not in plan.committed_items
            )
        return intervals

    def _charged(self, key: _Key, now: int) -> list[_Interval]:
        return self._committed.get(key, []) + self._reserved_intervals(key, now)

    def _sweep(self, now: int) -> None:
        for plan_id in sorted(
            plan_id
            for plan_id, plan in self._plans.items()
            if plan.expiry <= now
        ):
            del self._plans[plan_id]
            self._pending_publications.pop(plan_id, None)
        for canceled_key in sorted(
            canceled_key
            for canceled_key, (_signature, expiry) in self._canceled_idempotency.items()
            if expiry <= now
        ):
            del self._canceled_idempotency[canceled_key]
        for plan_id in sorted(
            plan_id
            for plan_id, expiry in self._terminal_plan_ids.items()
            if expiry <= now
        ):
            del self._terminal_plan_ids[plan_id]

        live_keys = {
            plan.key for plan in self._plans.values()
        } | {
            key for key, _idempotency_digest in self._canceled_idempotency
        } | {
            key for key, intervals in self._committed.items() if intervals
        }
        for key in sorted(set(self._total_bytes) - live_keys):
            del self._total_bytes[key]

    # -- plan / commit / cancel ----------------------------------------------------------------

    def plan(
        self,
        *,
        principal_id: str,
        content_family: str,
        total_bytes: int,
        candidates: list[tuple[str, int, int]],
        idempotency_key: str,
        now: int,
        ttl_seconds: int = DEFAULT_PLAN_TTL_SECONDS,
        request_context: str = "",
    ) -> DisclosurePlanResult:
        return self._plan(
            principal_id=principal_id,
            content_family=content_family,
            total_bytes=total_bytes,
            candidates=candidates,
            idempotency_key=idempotency_key,
            now=now,
            ttl_seconds=ttl_seconds,
            request_context=request_context,
            publication_token=None,
        )

    def plan_for_publication(
        self,
        *,
        principal_id: str,
        content_family: str,
        total_bytes: int,
        candidates: list[tuple[str, int, int]],
        idempotency_key: str,
        now: int,
        ttl_seconds: int = DEFAULT_PLAN_TTL_SECONDS,
        request_context: str = "",
    ) -> tuple[DisclosurePlanResult, _PlanPublicationGuard | None]:
        """Reserve a plan and return a discard capability only when this call created it."""

        token = object()
        try:
            result = self._plan(
                principal_id=principal_id,
                content_family=content_family,
                total_bytes=total_bytes,
                candidates=candidates,
                idempotency_key=idempotency_key,
                now=now,
                ttl_seconds=ttl_seconds,
                request_context=request_context,
                publication_token=token,
            )
        except Exception:
            pending_plan_id = next(
                (
                    plan_id
                    for plan_id, pending_token in self._pending_publications.items()
                    if pending_token is token
                ),
                None,
            )
            if pending_plan_id is not None:
                self.discard_unpublished_plan(
                    _PlanPublicationGuard(plan_id=pending_plan_id, _token=token)
                )
            raise
        guard = (
            _PlanPublicationGuard(plan_id=result.plan_id, _token=token)
            if self._pending_publications.get(result.plan_id) is token
            else None
        )
        return result, guard

    def mark_plan_published(self, guard: _PlanPublicationGuard) -> None:
        """Consume a valid guard after its engine-side plan has been published."""

        self._assert_active()
        self._guarded_unpublished_plan(guard)
        del self._pending_publications[guard.plan_id]

    def discard_unpublished_plan(self, guard: _PlanPublicationGuard) -> None:
        """Discard only the uncommitted plan created by the guard's own reservation call."""

        plan = self._guarded_unpublished_plan(guard)
        if plan.committed_items:
            raise DisclosureError("a committed disclosure plan cannot be discarded")
        del self._plans[guard.plan_id]
        del self._pending_publications[guard.plan_id]
        self._drop_unused_total(plan.key)

    def _plan(
        self,
        *,
        principal_id: str,
        content_family: str,
        total_bytes: int,
        candidates: list[tuple[str, int, int]],
        idempotency_key: str,
        now: int,
        ttl_seconds: int,
        request_context: str,
        publication_token: object | None,
    ) -> DisclosurePlanResult:
        self._assert_active()
        if not 1 <= len(candidates) <= _MAX_CANDIDATES:
            raise DisclosureError("a plan must have 1-20 candidates")
        if total_bytes < 0:
            raise DisclosureError("asset size must be non-negative")
        self._sweep(now)
        ttl = max(1, min(MAX_PLAN_TTL_SECONDS, ttl_seconds))
        key = (principal_id, content_family)
        known_total = self._total_bytes.get(key)
        if known_total is not None and known_total != total_bytes:
            raise DisclosureError("asset size changed for an immutable content family")
        budget = disclosure_budget(total_bytes, hard=self._hard)

        valid: list[tuple[str, int, int]] = []
        rejected: list[RejectedCandidate] = []
        normalized_candidates = sorted(candidates, key=lambda item: (item[1], item[2], item[0]))
        anchor_refs = [anchor_ref for anchor_ref, _start, _end in normalized_candidates]
        if (
            any(not isinstance(anchor_ref, str) or not anchor_ref for anchor_ref in anchor_refs)
            or len(set(anchor_refs)) != len(anchor_refs)
        ):
            raise DisclosureError("disclosure candidates must use unique non-empty anchors")
        for anchor_ref, start, end in normalized_candidates:
            if not _valid_span(start, end, total_bytes):
                rejected.append(RejectedCandidate(anchor_ref=anchor_ref, reason="INVALID_SPAN"))
            elif end - start > PER_CALL_MAX_BYTES:
                rejected.append(RejectedCandidate(anchor_ref=anchor_ref, reason="PER_CALL_LIMIT"))
            else:
                valid.append((anchor_ref, start, end))

        signature = self._signature(
            key,
            total_bytes=total_bytes,
            candidates=normalized_candidates,
            ttl_seconds=ttl,
            request_context=request_context,
        )
        idempotency_digest = self._idempotency_digest(idempotency_key)
        existing = self._find_by_idempotency(
            key,
            idempotency_digest=idempotency_digest,
            signature=signature,
            now=now,
        )
        if existing is not None:
            return self._describe(existing, now)

        outstanding = sum(1 for plan in self._plans.values() if plan.key == key and plan.expiry > now)
        max_outstanding = _HARD_MAX_OUTSTANDING if self._hard else _DEFAULT_MAX_OUTSTANDING
        if outstanding >= max_outstanding:
            raise DisclosureError("too many outstanding disclosure plans")
        live_identities = sum(
            plan.key[0] == principal_id for plan in self._plans.values()
        ) + sum(
            canceled_key[0][0] == principal_id
            for canceled_key in self._canceled_idempotency
        )
        if live_identities >= _MAX_LIVE_PLAN_IDENTITIES:
            raise DisclosureError("too many live disclosure plan identities")

        plan_id = self._new_plan_id()
        reserved: dict[str, _Interval] = {}
        item_anchor_refs: dict[str, tuple[str, ...]] = {}
        charged = self._charged(key, now)
        accepted: list[tuple[str, int, int]] = []
        accepted_intervals: list[_Interval] = []
        for anchor_ref, start, end in valid:
            span = (start, end)
            if _unique_bytes(charged + accepted_intervals + [span]) <= budget:
                accepted.append((anchor_ref, start, end))
                accepted_intervals.append(span)
            else:
                rejected.append(
                    RejectedCandidate(
                        anchor_ref=anchor_ref,
                        reason="BUDGET_EXCEEDED",
                    )
                )

        for span in _bounded_merge(
            accepted_intervals,
            limit=PER_CALL_MAX_BYTES,
        ):
            contributing = tuple(
                dict.fromkeys(
                    ref
                    for ref, start, end in accepted
                    if start < span[1] and span[0] < end
                )
            )
            item_id = "slice-" + hashlib.sha256(
                f"source-slice-item.v1:{plan_id}:{span[0]}:{span[1]}".encode()
            ).hexdigest()[:16]
            reserved[item_id] = span
            item_anchor_refs[item_id] = contributing

        plan = _Plan(
            plan_id=plan_id,
            key=key,
            signature=signature,
            idempotency_digest=idempotency_digest,
            reserved=reserved,
            anchor_refs=item_anchor_refs,
            rejected=tuple(rejected),
            expiry=now + ttl,
        )
        # Install family state only after every fallible allocation/build step has completed. A
        # publication token keeps the new reservation internal until its coordinating engine has
        # atomically installed the matching plan; direct ledger plans are immediately publishable.
        self._total_bytes.setdefault(key, total_bytes)
        self._plans[plan_id] = plan
        if publication_token is not None:
            self._pending_publications[plan_id] = publication_token
        return self._describe(plan, now)

    def commit(self, plan_id: str, item_id: str, now: int) -> _Interval:
        self._assert_active()
        self._sweep(now)
        plan = self._plans.get(plan_id)
        if plan is None:
            raise DisclosureError("disclosure plan is unknown or expired")
        if plan_id in self._pending_publications:
            raise DisclosureError("disclosure plan publication is incomplete")
        interval = plan.reserved.get(item_id)
        if interval is None:
            raise DisclosureError("disclosure plan item is unknown")
        if interval[1] - interval[0] > PER_CALL_MAX_BYTES:
            raise DisclosureError("disclosure plan item exceeds the per-call limit")
        if item_id in plan.committed_items:
            return interval  # idempotent replay of an already-committed slice
        # Durably commit the interval BEFORE the caller serializes the slice text. When a journal is
        # present the full committed state (with this interval) is persisted first; a persistence error
        # aborts the commit with nothing charged in memory and nothing disclosed (fail-closed).
        merged = _merge(self._committed.get(plan.key, []) + [interval])
        if self._journal is not None:
            snapshot = dict(self._committed)
            snapshot[plan.key] = merged
            durable_totals = {
                key: self._total_bytes[key]
                for key, intervals in snapshot.items()
                if intervals
            }
            try:
                self._journal.persist(snapshot, durable_totals)
            except OSError as exc:  # atomic-write / seal / disk failure -> abort, charge nothing
                raise DisclosureError("failed to durably record the disclosure") from exc
        self._committed[plan.key] = merged
        plan.committed_items.add(item_id)
        return interval

    def cancel(self, plan_id: str, now: int) -> CancelResult:
        self._assert_active()
        self._sweep(now)
        plan = self._plans.get(plan_id)
        if plan is None:
            raise DisclosureError("disclosure plan is unknown")
        if plan_id in self._pending_publications:
            raise DisclosureError("disclosure plan publication is incomplete")
        uncommitted = [i for item_id, i in plan.reserved.items() if item_id not in plan.committed_items]
        committed = [plan.reserved[item_id] for item_id in plan.committed_items]
        result = CancelResult(
            plan_id=plan_id,
            released_uncommitted_bytes=_unique_bytes(uncommitted),
            retained_committed_bytes=_unique_bytes(committed),
        )
        self._canceled_idempotency[(plan.key, plan.idempotency_digest)] = (
            plan.signature,
            plan.expiry,
        )
        self._terminal_plan_ids[plan.plan_id] = plan.expiry
        del self._plans[plan_id]  # committed intervals stay in self._committed
        return result

    # -- helpers -------------------------------------------------------------------------------

    def _assert_active(self) -> None:
        if self._journal is not None:
            self._journal.assert_active()

    def _guarded_unpublished_plan(self, guard: _PlanPublicationGuard) -> _Plan:
        if not isinstance(guard, _PlanPublicationGuard):
            raise DisclosureError("disclosure plan publication guard is invalid")
        token = self._pending_publications.get(guard.plan_id)
        plan = self._plans.get(guard.plan_id)
        if token is not guard._token or plan is None:
            raise DisclosureError("disclosure plan publication guard is invalid or consumed")
        return plan

    def _drop_unused_total(self, key: _Key) -> None:
        if (
            any(plan.key == key for plan in self._plans.values())
            or any(canceled_key == key for canceled_key, _digest in self._canceled_idempotency)
            or bool(self._committed.get(key))
        ):
            return
        self._total_bytes.pop(key, None)

    def _new_plan_id(self) -> str:
        for _attempt in range(_PLAN_ID_COLLISION_ATTEMPTS):
            try:
                suffix = secrets.token_hex(12)
            except OSError as exc:
                raise DisclosureError(
                    "could not allocate a disclosure plan identity"
                ) from exc
            if len(suffix) != 24 or any(character not in "0123456789abcdef" for character in suffix):
                continue
            plan_id = f"disclosure-{suffix}"
            if plan_id not in self._plans and plan_id not in self._terminal_plan_ids:
                return plan_id
        raise DisclosureError("could not allocate a unique disclosure plan identity")

    @staticmethod
    def _signature(
        key: _Key,
        *,
        total_bytes: int,
        candidates: list[tuple[str, int, int]],
        ttl_seconds: int,
        request_context: str,
    ) -> str:
        payload = json.dumps(
            {
                "key": list(key),
                "total_bytes": total_bytes,
                "candidates": candidates,
                "ttl_seconds": ttl_seconds,
                "request_context": request_context,
            },
            sort_keys=True, separators=(",", ":"),
        )
        return hashlib.sha256(payload.encode("utf-8")).hexdigest()

    @staticmethod
    def _idempotency_digest(idempotency_key: str) -> str:
        return hashlib.sha256(idempotency_key.encode("utf-8")).hexdigest()

    def _find_by_idempotency(
        self,
        key: _Key,
        *,
        idempotency_digest: str,
        signature: str,
        now: int,
    ) -> _Plan | None:
        for plan in self._plans.values():
            if (
                plan.key != key
                or plan.idempotency_digest != idempotency_digest
                or plan.expiry <= now
            ):
                continue
            if plan.plan_id in self._pending_publications:
                raise DisclosureError("disclosure plan publication is incomplete")
            if plan.signature != signature:
                raise DisclosureError("idempotency key was reused with different input")
            return plan
        canceled_key = (key, idempotency_digest)
        canceled = self._canceled_idempotency.get(canceled_key)
        if canceled is not None:
            canceled_signature, expiry = canceled
            if expiry > now:
                if canceled_signature != signature:
                    raise DisclosureError("idempotency key was reused with different input")
                raise DisclosureError("idempotency key belongs to a canceled disclosure plan")
            del self._canceled_idempotency[canceled_key]
        return None

    def _describe(self, plan: _Plan, now: int) -> DisclosurePlanResult:
        key = plan.key
        total = self._total_bytes.get(key, 0)
        budget = disclosure_budget(total, hard=self._hard)
        reserved_only = _unique_bytes(
            [i for item_id, i in plan.reserved.items() if item_id not in plan.committed_items]
        )
        charged = _unique_bytes(self._charged(key, now))
        items = tuple(
            ReservedItem(item_id=item_id, anchor_refs=plan.anchor_refs.get(item_id, ()), start=i[0], end=i[1])
            for item_id, i in sorted(plan.reserved.items(), key=lambda pair: pair[1])
        )
        return DisclosurePlanResult(
            plan_id=plan.plan_id,
            principal_id=key[0],
            content_family=key[1],
            total_bytes=total,
            budget_bytes=budget,
            committed_bytes=self.committed_bytes(*key),
            reserved_bytes=reserved_only,
            remaining_bytes=max(0, budget - charged),
            items=items,
            rejected=plan.rejected,
            expiry_epoch_seconds=plan.expiry,
        )


def _valid_span(start: object, end: object, total_bytes: int) -> bool:
    return (
        isinstance(start, int) and not isinstance(start, bool)
        and isinstance(end, int) and not isinstance(end, bool)
        and 0 <= start < end <= total_bytes
    )
