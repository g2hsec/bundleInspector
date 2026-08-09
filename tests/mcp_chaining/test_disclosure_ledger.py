"""Source-disclosure ledger (sub-increment 2e-i) — the cumulative unique-byte budget that makes
full-asset reconstruction impossible (doc 09 MCP-AI-013 / sec. 8.3; doc 11 VAL-037)."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from bundleInspector.mcp_server.privileged import disclosure
from bundleInspector.mcp_server.privileged.disclosure import (
    PER_CALL_MAX_BYTES,
    DisclosureError,
    DisclosurePlanResult,
    SourceDisclosureLedger,
    disclosure_budget,
)
from bundleInspector.mcp_server.privileged.disclosure_journal import (
    DisclosureJournal,
    DisclosureJournalLeaseError,
    JournalTamperError,
)

_LEDGER_KEY = b"disclosure-ledger-sealing-key-x-32b!"


def _restart(path) -> SourceDisclosureLedger:
    """A brand-new ledger backed by the same durable snapshot — simulates a process restart."""
    return SourceDisclosureLedger(journal=DisclosureJournal(path=path, key=_LEDGER_KEY))


def _close_restart(ledger: SourceDisclosureLedger) -> None:
    assert ledger._journal is not None
    ledger._journal.close()


def test_fork_inherited_ledger_is_revoked_before_planning_or_disclosure(tmp_path) -> None:
    ledger = _restart(tmp_path / "ledger.seal")
    journal = ledger._journal
    assert journal is not None

    if not hasattr(os, "fork"):
        owner_pid = journal._lease_owner_pid
        journal._lease_owner_pid = os.getpid() + 1
        try:
            with pytest.raises(
                DisclosureJournalLeaseError,
                match="lease is unavailable",
            ):
                ledger.plan(
                    principal_id="p",
                    content_family="fork-family",
                    total_bytes=1000,
                    candidates=[("child", 100, 200)],
                    idempotency_key="child-plan",
                    now=0,
                )
        finally:
            journal._lease_owner_pid = owner_pid
    else:
        read_fd, write_fd = os.pipe()
        child_pid = os.fork()
        if child_pid == 0:
            os.close(read_fd)
            outcome: bytes
            inherited_handle_revoked = (
                journal._lease_handle is None
                and journal._lease_owner_pid is None
            )
            try:
                child_plan = ledger.plan(
                    principal_id="p",
                    content_family="fork-family",
                    total_bytes=1000,
                    candidates=[("child", 100, 200)],
                    idempotency_key="child-plan",
                    now=0,
                )
            except DisclosureJournalLeaseError:
                outcome = (
                    b"PLAN_BLOCKED_REVOKED"
                    if inherited_handle_revoked
                    else b"PLAN_BLOCKED_HANDLE_LIVE"
                )
            else:
                try:
                    ledger.commit(
                        child_plan.plan_id,
                        child_plan.items[0].item_id,
                        0,
                    )
                except DisclosureJournalLeaseError:
                    outcome = b"COMMIT_ONLY"
                else:
                    outcome = b"BYPASS"
            os.write(write_fd, outcome)
            os.close(write_fd)
            os._exit(0)

        os.close(write_fd)
        try:
            outcome = os.read(read_fd, 64)
        finally:
            os.close(read_fd)
            waited_pid, status = os.waitpid(child_pid, 0)
        assert waited_pid == child_pid
        assert os.waitstatus_to_exitcode(status) == 0
        assert outcome == b"PLAN_BLOCKED_REVOKED"

    with pytest.raises(
        DisclosureJournalLeaseError,
        match="state is already active",
    ):
        _restart(tmp_path / "ledger.seal")

    parent_plan = ledger.plan(
        principal_id="p",
        content_family="fork-family",
        total_bytes=1000,
        candidates=[("parent", 0, 100)],
        idempotency_key="parent-plan",
        now=0,
    )
    ledger.commit(parent_plan.plan_id, parent_plan.items[0].item_id, 0)
    assert ledger.committed_bytes("p", "fork-family") == 100
    _close_restart(ledger)


@pytest.mark.parametrize(
    ("n", "default", "hard"),
    [(0, 0, 0), (1, 0, 0), (4, 0, 0), (5, 0, 1), (100, 10, 20), (10**6, 64 * 1024, 200000), (10**7, 64 * 1024, 256 * 1024)],
)
def test_budget_is_bounded_below_the_asset_size(n: int, default: int, hard: bool) -> None:
    assert disclosure_budget(n) == default
    assert disclosure_budget(n, hard=True) == hard
    if n > 0:
        assert disclosure_budget(n) < n and disclosure_budget(n, hard=True) < n


def test_plan_reserves_within_budget_and_rejects_the_rest() -> None:
    ledger = SourceDisclosureLedger()  # N=100 -> default budget 10
    result = ledger.plan(
        principal_id="alice", content_family="fam", total_bytes=100,
        candidates=[("a0", 0, 8), ("a1", 90, 105), ("a2", 20, 40)], idempotency_key="k", now=0,
    )
    reasons = {r.reason for r in result.rejected}
    assert "INVALID_SPAN" in reasons  # 90..105 exceeds N=100
    assert "BUDGET_EXCEEDED" in reasons  # 20..40 (20 bytes) cannot fit under budget 10 after 0..8
    assert result.reserved_bytes == 8 and result.remaining_bytes == 2


def test_overlapping_candidates_merge_and_count_once() -> None:
    ledger = SourceDisclosureLedger()
    result = ledger.plan(
        principal_id="p", content_family="f", total_bytes=1000,
        candidates=[("a", 0, 8), ("b", 4, 10)], idempotency_key="k", now=0,
    )
    assert len(result.items) == 1 and result.items[0].byte_length == 10  # [0,10) union
    assert set(result.items[0].anchor_refs) == {"a", "b"}


def test_exact_per_call_limit_is_accepted() -> None:
    ledger = SourceDisclosureLedger()
    result = ledger.plan(
        principal_id="p",
        content_family="f",
        total_bytes=200_000,
        candidates=[("a", 0, PER_CALL_MAX_BYTES)],
        idempotency_key="exact-cap",
        now=0,
    )
    assert [(item.start, item.end, item.byte_length) for item in result.items] == [
        (0, PER_CALL_MAX_BYTES, PER_CALL_MAX_BYTES)
    ]


def test_overlapping_exact_cap_candidates_are_partitioned_without_loss_or_double_charge() -> None:
    ledger = SourceDisclosureLedger()
    result = ledger.plan(
        principal_id="p",
        content_family="f",
        total_bytes=300_000,
        candidates=[
            ("a", 0, PER_CALL_MAX_BYTES),
            ("b", 10_000, 10_000 + PER_CALL_MAX_BYTES),
        ],
        idempotency_key="overlap-cap",
        now=0,
    )

    assert [(item.start, item.end) for item in result.items] == [
        (0, PER_CALL_MAX_BYTES),
        (PER_CALL_MAX_BYTES, 10_000 + PER_CALL_MAX_BYTES),
    ]
    assert all(0 < item.byte_length <= PER_CALL_MAX_BYTES for item in result.items)
    assert result.items[0].anchor_refs == ("a", "b")
    assert result.items[1].anchor_refs == ("b",)
    assert result.reserved_bytes == 10_000 + PER_CALL_MAX_BYTES

    for item in result.items:
        ledger.commit(result.plan_id, item.item_id, 0)
    assert ledger.committed_bytes("p", "f") == 10_000 + PER_CALL_MAX_BYTES
    canceled = ledger.cancel(result.plan_id, 0)
    assert canceled.retained_committed_bytes == 10_000 + PER_CALL_MAX_BYTES
    assert canceled.released_uncommitted_bytes == 0


def test_budget_admission_is_anchor_atomic_and_order_invariant() -> None:
    candidates = [
        ("a", 0, PER_CALL_MAX_BYTES),
        ("b", 8_192, 8_192 + PER_CALL_MAX_BYTES),
    ]
    results = []
    for ordered in (candidates, list(reversed(candidates))):
        ledger = SourceDisclosureLedger()
        results.append(
            ledger.plan(
                principal_id="p",
                content_family="f",
                total_bytes=200_000,
                candidates=ordered,
                idempotency_key="atomic",
                now=0,
            )
        )

    assert [
        (
            tuple((item.start, item.end, item.anchor_refs) for item in result.items),
            result.rejected,
            result.reserved_bytes,
            result.remaining_bytes,
        )
        for result in results
    ] == [
        (
            tuple((item.start, item.end, item.anchor_refs) for item in results[0].items),
            results[0].rejected,
            results[0].reserved_bytes,
            results[0].remaining_bytes,
        )
    ] * 2
    result = results[0]
    accepted = {
        anchor
        for item in result.items
        for anchor in item.anchor_refs
    }
    rejected = {item.anchor_ref for item in result.rejected}
    assert accepted == {"a"}
    assert rejected == {"b"}
    assert accepted.isdisjoint(rejected)
    assert [(item.start, item.end, item.anchor_refs) for item in result.items] == [
        (0, PER_CALL_MAX_BYTES, ("a",))
    ]
    assert result.reserved_bytes == PER_CALL_MAX_BYTES


def test_anchor_atomic_budget_uses_only_unique_delta_against_committed_bytes() -> None:
    ledger = SourceDisclosureLedger()
    first = ledger.plan(
        principal_id="p",
        content_family="f",
        total_bytes=100_000,
        candidates=[("initial", 0, 10_000)],
        idempotency_key="initial",
        now=0,
    )
    ledger.commit(first.plan_id, first.items[0].item_id, 0)
    ledger.cancel(first.plan_id, 0)

    result = ledger.plan(
        principal_id="p",
        content_family="f",
        total_bytes=100_000,
        candidates=[
            ("covered", 2_000, 8_000),
            ("extends", 5_000, 11_000),
        ],
        idempotency_key="overlap-atomic",
        now=1,
    )
    assert [(item.start, item.end, item.anchor_refs) for item in result.items] == [
        (2_000, 8_000, ("covered",))
    ]
    assert [(item.anchor_ref, item.reason) for item in result.rejected] == [
        ("extends", "BUDGET_EXCEEDED")
    ]
    # ``reserved_bytes`` is local to this plan's uncommitted item union. The accepted interval is
    # entirely covered by the durable commit, so it has zero marginal effect on the global budget.
    assert result.reserved_bytes == 6_000
    state = ledger.budget_state("p", "f", now=1)
    assert state.committed_bytes == 10_000
    assert state.charged_bytes == 10_000
    assert state.remaining_bytes == 0
    assert result.remaining_bytes == 0
    canceled = ledger.cancel(result.plan_id, 1)
    assert canceled.released_uncommitted_bytes == 6_000
    assert canceled.retained_committed_bytes == 0
    after_cancel = ledger.budget_state("p", "f", now=1)
    assert after_cancel.committed_bytes == 10_000
    assert after_cancel.charged_bytes == 10_000
    assert after_cancel.remaining_bytes == 0


def test_ledger_rejects_duplicate_anchor_identity_before_reservation() -> None:
    ledger = SourceDisclosureLedger()
    with pytest.raises(DisclosureError, match="unique"):
        ledger.plan(
            principal_id="p",
            content_family="f",
            total_bytes=1000,
            candidates=[("anchor", 0, 8), ("anchor", 20, 28)],
            idempotency_key="duplicate-anchor",
            now=0,
        )
    assert not ledger._plans


def test_plan_identity_is_random_not_a_content_family_digest() -> None:
    arguments = {
        "principal_id": "p",
        "content_family": "a" * 64,
        "total_bytes": 1000,
        "candidates": [("anchor", 0, 8)],
        "idempotency_key": "same-key",
        "now": 1000,
    }
    first = SourceDisclosureLedger().plan(**arguments)
    second = SourceDisclosureLedger().plan(**arguments)
    assert first.plan_id != second.plan_id
    assert first.plan_id.startswith("disclosure-")
    assert len(first.plan_id) == 35


@pytest.mark.parametrize("terminal", [False, True])
def test_plan_identity_collision_exhaustion_fails_closed(
    monkeypatch: pytest.MonkeyPatch,
    terminal: bool,
) -> None:
    ledger = SourceDisclosureLedger(hard=True)
    monkeypatch.setattr(disclosure.secrets, "token_hex", lambda _size: "a" * 24)
    first = ledger.plan(
        principal_id="p",
        content_family="f",
        total_bytes=1000,
        candidates=[("first", 0, 8)],
        idempotency_key="first",
        now=0,
    )
    assert first.plan_id == f"disclosure-{'a' * 24}"
    if terminal:
        ledger.cancel(first.plan_id, 0)
    with pytest.raises(DisclosureError, match="identity"):
        ledger.plan(
            principal_id="p",
            content_family="f",
            total_bytes=1000,
            candidates=[("second", 20, 28)],
            idempotency_key="second",
            now=0,
        )


def test_plan_identity_allocation_failure_does_not_publish_orphan_family_state(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ledger = SourceDisclosureLedger(hard=True)
    monkeypatch.setattr(disclosure.secrets, "token_hex", lambda _size: "b" * 24)
    live = ledger.plan(
        principal_id="p",
        content_family="live-family",
        total_bytes=1000,
        candidates=[("live", 0, 8)],
        idempotency_key="live",
        now=0,
    )
    assert live.plan_id == f"disclosure-{'b' * 24}"

    for index in range(64):
        with pytest.raises(DisclosureError, match="identity"):
            ledger.plan(
                principal_id="p",
                content_family=f"failed-family-{index}",
                total_bytes=1000 + index,
                candidates=[(f"failed-{index}", 0, 8)],
                idempotency_key=f"failed-{index}",
                now=0,
            )

    assert set(ledger._plans) == {live.plan_id}
    assert ledger._total_bytes == {("p", "live-family"): 1000}
    assert not ledger._canceled_idempotency
    assert not ledger._terminal_plan_ids


@pytest.mark.parametrize(
    "candidates",
    [
        [("a", 0, 10_000), ("b", 10_000, 20_000)],
        [("a", 0, 9_000), ("b", 8_000, 17_000), ("c", 16_000, 25_000)],
    ],
)
def test_adjacent_and_transitive_unions_partition_into_contiguous_bounded_items(
    candidates: list[tuple[str, int, int]],
) -> None:
    ledger = SourceDisclosureLedger()
    result = ledger.plan(
        principal_id="p",
        content_family="f",
        total_bytes=300_000,
        candidates=candidates,
        idempotency_key="bounded-union",
        now=0,
    )

    assert result.items[0].start == 0
    assert result.items[-1].end == max(end for _ref, _start, end in candidates)
    assert all(
        left.end == right.start
        for left, right in zip(result.items, result.items[1:], strict=False)
    )
    assert all(0 < item.byte_length <= PER_CALL_MAX_BYTES for item in result.items)
    assert sum(item.byte_length for item in result.items) == result.items[-1].end
    assert {
        anchor
        for item in result.items
        for anchor in item.anchor_refs
    } == {ref for ref, _start, _end in candidates}


def test_per_call_limit_rejects_oversized_span() -> None:
    ledger = SourceDisclosureLedger()
    result = ledger.plan(
        principal_id="p", content_family="f", total_bytes=10**6,
        candidates=[("a", 0, PER_CALL_MAX_BYTES + 1)], idempotency_key="k", now=0,
    )
    assert not result.items and result.rejected[0].reason == "PER_CALL_LIMIT"


@pytest.mark.parametrize("hard", [False, True])
def test_reconstruction_attack_cannot_disclose_the_full_asset(hard: bool) -> None:
    n = 100_000
    ledger = SourceDisclosureLedger(hard=hard)
    budget = disclosure_budget(n, hard=hard)
    offset, step, tick = 0, 8000, 0
    while tick < 1000 and ledger.committed_bytes("eve", "asset-X") < budget:
        tick += 1
        start, end = offset, min(n, offset + step)
        if start >= end:
            offset = 0  # wrap and keep trying different regions
            continue
        result = ledger.plan(
            principal_id="eve", content_family="asset-X", total_bytes=n,
            candidates=[("anchor", start, end)], idempotency_key=f"k{tick}", now=tick,
        )
        if result.items:
            ledger.commit(result.plan_id, result.items[0].item_id, tick)
            offset = result.items[0].end
        else:
            offset = end  # this region exhausted; try the next
        ledger.cancel(result.plan_id, tick)  # free the single outstanding slot
    committed = ledger.committed_bytes("eve", "asset-X")
    assert committed <= budget < n  # the whole asset can never be assembled


# --- I4: durable, restart-surviving budget ------------------------------------------------------


def test_committed_charge_survives_a_restart(tmp_path) -> None:
    path = tmp_path / "ledger.seal"
    ledger = _restart(path)
    first = ledger.plan(
        principal_id="p", content_family="fam", total_bytes=1000,
        candidates=[("a", 0, 60)], idempotency_key="k1", now=0,  # budget 100
    )
    ledger.commit(first.plan_id, first.items[0].item_id, 0)
    assert ledger.committed_bytes("p", "fam") == 60
    _close_restart(ledger)

    # A brand-new ledger from the same durable snapshot restores the charge — it is NOT reset.
    reborn = _restart(path)
    assert reborn.committed_bytes("p", "fam") == 60
    second = reborn.plan(
        principal_id="p", content_family="fam", total_bytes=1000,
        candidates=[("b", 100, 200)], idempotency_key="k2", now=1,
    )
    assert second.committed_bytes == 60 and second.remaining_bytes == 40  # budget still exhausted to 40
    _close_restart(reborn)


def test_reconstruction_attack_across_restarts_is_blocked(tmp_path) -> None:
    # The core VAL-037 restart attack: induce a restart, re-plan, re-commit, repeat toward reconstruction.
    # With the durable ledger the cumulative committed charge never exceeds the budget (< asset size N).
    path = tmp_path / "ledger.seal"
    n = 1000
    budget = disclosure_budget(n)
    tick = 0
    for restart in range(30):
        ledger = _restart(path)  # fresh process each round, same durable snapshot
        start = (restart * 37) % (n - 40)
        result = ledger.plan(
            principal_id="eve", content_family="asset-X", total_bytes=n,
            candidates=[("a", start, start + 40)], idempotency_key=f"r{restart}", now=tick,
        )
        for item in result.items:
            ledger.commit(result.plan_id, item.item_id, tick)
        tick += 1
        assert ledger.committed_bytes("eve", "asset-X") <= budget < n
        _close_restart(ledger)

    final = _restart(path)
    committed = final.committed_bytes("eve", "asset-X")
    assert 0 < committed <= budget < n  # some bytes disclosed, but strictly below the whole asset
    _close_restart(final)


def test_persist_failure_fails_closed_without_charging(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    journal = DisclosureJournal(path=tmp_path / "failing-ledger.seal", key=_LEDGER_KEY)

    def fail_persist(_committed: object, _totals: object) -> None:
        raise OSError("simulated disk failure")

    monkeypatch.setattr(journal, "persist", fail_persist)
    ledger = SourceDisclosureLedger(journal=journal)
    try:
        plan = ledger.plan(
            principal_id="p", content_family="f", total_bytes=1000,
            candidates=[("a", 0, 50)], idempotency_key="k", now=0,
        )
        with pytest.raises(DisclosureError):
            ledger.commit(plan.plan_id, plan.items[0].item_id, 0)
        assert ledger.committed_bytes("p", "f") == 0
    finally:
        journal.close()


def test_tampered_snapshot_refuses_to_construct_the_ledger(tmp_path) -> None:
    path = tmp_path / "ledger.seal"
    ledger = _restart(path)
    plan = ledger.plan(
        principal_id="p", content_family="f", total_bytes=1000,
        candidates=[("a", 0, 50)], idempotency_key="k", now=0,
    )
    ledger.commit(plan.plan_id, plan.items[0].item_id, 0)
    _close_restart(ledger)
    blob = bytearray(path.read_bytes())
    blob[-1] ^= 0xFF
    path.write_bytes(bytes(blob))
    with pytest.raises(JournalTamperError):
        _restart(path)  # a tampered budget snapshot must fail closed, never silently reset


def test_committed_charge_never_resets_across_new_plans_or_aliases() -> None:
    ledger = SourceDisclosureLedger()
    first = ledger.plan(
        principal_id="p", content_family="fam", total_bytes=1000,
        candidates=[("a", 0, 60)], idempotency_key="k1", now=0,  # budget 100
    )
    ledger.commit(first.plan_id, first.items[0].item_id, 0)
    ledger.cancel(first.plan_id, 0)
    assert ledger.committed_bytes("p", "fam") == 60
    # a brand-new plan (even a fresh idempotency key / "alias" reuse) still sees the committed charge
    second = ledger.plan(
        principal_id="p", content_family="fam", total_bytes=1000,
        candidates=[("b", 100, 200)], idempotency_key="k2", now=1,
    )
    assert second.committed_bytes == 60 and second.remaining_bytes == 40
    # and reserving 100 new bytes when only 40 remain is capped
    assert not second.items and second.rejected[0].reason == "BUDGET_EXCEEDED"


def test_cancel_releases_uncommitted_only() -> None:
    ledger = SourceDisclosureLedger()
    plan = ledger.plan(
        principal_id="p", content_family="f", total_bytes=1000,
        candidates=[("a", 0, 50), ("b", 100, 150)], idempotency_key="k", now=0,
    )
    committed_item = plan.items[0]
    ledger.commit(plan.plan_id, committed_item.item_id, 0)
    result = ledger.cancel(plan.plan_id, 0)
    assert result.retained_committed_bytes == 50 and result.released_uncommitted_bytes == 50
    assert ledger.committed_bytes("p", "f") == 50


def test_identical_request_is_idempotent() -> None:
    ledger = SourceDisclosureLedger()

    def plan() -> DisclosurePlanResult:
        return ledger.plan(
            principal_id="p",
            content_family="f",
            total_bytes=1000,
            candidates=[("a", 0, 8), ("b", 4, 10)],
            idempotency_key="k",
            now=0,
        )

    first = plan()
    second = plan()
    assert first.plan_id == second.plan_id and len(ledger._plans) == 1


def test_idempotent_replay_preserves_rejections_exactly() -> None:
    ledger = SourceDisclosureLedger()

    def plan() -> DisclosurePlanResult:
        return ledger.plan(
            principal_id="p",
            content_family="f",
            total_bytes=100,
            candidates=[("valid", 0, 8), ("invalid", 90, 105)],
            idempotency_key="replay",
            now=0,
        )

    first = plan()
    second = plan()
    assert second == first
    assert [(item.anchor_ref, item.reason) for item in second.rejected] == [
        ("invalid", "INVALID_SPAN")
    ]


@pytest.mark.parametrize(
    ("candidates", "ttl_seconds"),
    [
        ([("other-anchor", 0, 8)], 30),
        ([("anchor", 1, 9)], 30),
        ([("anchor", 0, 8)], 29),
    ],
)
def test_active_idempotency_key_reuse_with_changed_request_fails_closed(
    candidates: list[tuple[str, int, int]],
    ttl_seconds: int,
) -> None:
    ledger = SourceDisclosureLedger()
    ledger.plan(
        principal_id="p",
        content_family="f",
        total_bytes=1000,
        candidates=[("anchor", 0, 8)],
        idempotency_key="same-key",
        now=0,
        ttl_seconds=30,
    )
    with pytest.raises(DisclosureError, match="idempotency"):
        ledger.plan(
            principal_id="p",
            content_family="f",
            total_bytes=1000,
            candidates=candidates,
            idempotency_key="same-key",
            now=1,
            ttl_seconds=ttl_seconds,
        )


def test_content_family_total_is_immutable() -> None:
    ledger = SourceDisclosureLedger()
    ledger.plan(
        principal_id="p",
        content_family="f",
        total_bytes=1000,
        candidates=[("anchor", 0, 8)],
        idempotency_key="first",
        now=0,
    )
    with pytest.raises(DisclosureError, match="size"):
        ledger.plan(
            principal_id="p",
            content_family="f",
            total_bytes=1001,
            candidates=[("anchor", 0, 8)],
            idempotency_key="second",
            now=1,
        )


def test_canceled_idempotency_key_cannot_reopen_its_plan_before_expiry() -> None:
    ledger = SourceDisclosureLedger()
    first = ledger.plan(
        principal_id="p",
        content_family="f",
        total_bytes=1000,
        candidates=[("anchor", 0, 8)],
        idempotency_key="cancel-replay",
        now=0,
        ttl_seconds=30,
    )
    ledger.cancel(first.plan_id, 1)
    with pytest.raises(DisclosureError, match="idempotency"):
        ledger.plan(
            principal_id="p",
            content_family="f",
            total_bytes=1000,
            candidates=[("anchor", 0, 8)],
            idempotency_key="cancel-replay",
            now=2,
            ttl_seconds=30,
        )


def test_expired_idempotency_key_can_create_a_distinct_plan_identity() -> None:
    ledger = SourceDisclosureLedger()
    first = ledger.plan(
        principal_id="p",
        content_family="f",
        total_bytes=1000,
        candidates=[("anchor", 0, 8)],
        idempotency_key="expired-replay",
        now=0,
        ttl_seconds=1,
    )
    second = ledger.plan(
        principal_id="p",
        content_family="f",
        total_bytes=1000,
        candidates=[("anchor", 0, 8)],
        idempotency_key="expired-replay",
        now=2,
        ttl_seconds=1,
    )
    assert second.items
    assert second.plan_id != first.plan_id


def test_expired_plan_sweep_bounds_transient_plans_and_uncommitted_sizes() -> None:
    ledger = SourceDisclosureLedger()
    for index in range(1_000):
        ledger.plan(
            principal_id="p",
            content_family=f"family-{index}",
            total_bytes=1000,
            candidates=[("anchor", 0, 8)],
            idempotency_key=f"key-{index}",
            now=index * 2,
            ttl_seconds=1,
        )
    assert len(ledger._plans) == 1
    assert len(ledger._total_bytes) == 1


def test_live_active_and_terminal_plan_identities_are_globally_bounded() -> None:
    ledger = SourceDisclosureLedger()
    max_live_identities = 256
    for index in range(max_live_identities):
        plan = ledger.plan(
            principal_id="p",
            content_family=f"family-{index}",
            total_bytes=1000,
            candidates=[("anchor", 0, 8)],
            idempotency_key=f"key-{index}",
            now=0,
            ttl_seconds=60,
        )
        ledger.cancel(plan.plan_id, 0)
    assert len(ledger._plans) == 0
    assert len(ledger._canceled_idempotency) == max_live_identities
    assert len(ledger._terminal_plan_ids) == max_live_identities
    assert len(ledger._total_bytes) == max_live_identities

    with pytest.raises(DisclosureError, match="live disclosure plan"):
        ledger.plan(
            principal_id="p",
            content_family="family-overflow",
            total_bytes=1000,
            candidates=[("anchor", 0, 8)],
            idempotency_key="key-overflow",
            now=0,
            ttl_seconds=60,
        )

    recovered = ledger.plan(
        principal_id="p",
        content_family="family-recovered",
        total_bytes=1000,
        candidates=[("anchor", 0, 8)],
        idempotency_key="key-recovered",
        now=61,
        ttl_seconds=60,
    )
    assert recovered.items
    assert len(ledger._canceled_idempotency) == 0
    assert len(ledger._terminal_plan_ids) == 0
    assert len(ledger._plans) == 1
    assert set(ledger._total_bytes) == {("p", "family-recovered")}


def test_expiry_sweep_never_evicts_committed_budget_or_its_size() -> None:
    ledger = SourceDisclosureLedger()
    committed_plan = ledger.plan(
        principal_id="p",
        content_family="committed-family",
        total_bytes=1000,
        candidates=[("anchor", 0, 8)],
        idempotency_key="committed",
        now=0,
        ttl_seconds=1,
    )
    ledger.commit(committed_plan.plan_id, committed_plan.items[0].item_id, 0)
    ledger.plan(
        principal_id="p",
        content_family="new-family",
        total_bytes=1000,
        candidates=[("anchor", 0, 8)],
        idempotency_key="new",
        now=2,
        ttl_seconds=1,
    )
    assert ledger.committed_bytes("p", "committed-family") == 8
    assert ledger._total_bytes[("p", "committed-family")] == 1000


def test_expired_plan_releases_its_reservation() -> None:
    ledger = SourceDisclosureLedger()  # default outstanding limit is 1
    first = ledger.plan(
        principal_id="p", content_family="f", total_bytes=1000,
        candidates=[("a", 0, 50)], idempotency_key="k1", now=0, ttl_seconds=30,
    )
    assert first.items
    # a second plan while the first is outstanding is refused...
    with pytest.raises(DisclosureError, match="outstanding"):
        ledger.plan(principal_id="p", content_family="f", total_bytes=1000,
                    candidates=[("b", 100, 150)], idempotency_key="k2", now=1)
    # ...but after the first expires (uncommitted), its reservation frees and a new plan succeeds
    later = ledger.plan(
        principal_id="p", content_family="f", total_bytes=1000,
        candidates=[("b", 100, 150)], idempotency_key="k2", now=100,
    )
    assert later.items and later.reserved_bytes == 50


def test_concurrent_hard_plans_share_one_budget() -> None:
    ledger = SourceDisclosureLedger(hard=True)  # N=1000 -> hard budget 200; outstanding 4
    plans = []
    for index in range(4):
        base = index * 100
        plans.append(
            ledger.plan(
                principal_id="p", content_family="f", total_bytes=1000,
                candidates=[("a", base, base + 100)], idempotency_key=f"k{index}", now=0,
            )
        )
    # Per-plan ``reserved_bytes`` values are not additive when plans overlap. The authoritative
    # cross-plan charge is the ledger's unique committed + live-reserved interval union.
    state = ledger.budget_state("p", "f", now=0)
    assert state.charged_bytes <= disclosure_budget(1000, hard=True) == 200
    assert state.remaining_bytes == 0
    assert [plan.reserved_bytes for plan in plans] == [100, 100, 0, 0]


@pytest.mark.parametrize("n", [0, 1, 4])
def test_tiny_asset_discloses_nothing(n: int) -> None:
    ledger = SourceDisclosureLedger()
    result = ledger.plan(
        principal_id="p", content_family="f", total_bytes=n,
        candidates=[("a", 0, max(1, n))], idempotency_key="k", now=0,
    )
    assert not result.items and result.budget_bytes == 0
