"""WP-BF B4: a stored report's raw snapshot lifetime never depends on executor scheduling.

``asyncio.to_thread`` hands its callable and arguments to a ``concurrent.futures`` work item. The
worker thread completes the item's future and only afterwards drops the item. A worker that stays in
that window (OS preemption or GIL scheduling under load) used to keep the raw snapshot alive while the
next storage stage was already encoding the payload, and after ``store_report`` had returned. The
shared helper (``tests/fixtures/wpbf_executor_linger.py``) holds every finished work item in exactly
that window until the test has made its observations, so each check is deterministic instead of
load-dependent.
"""

from __future__ import annotations

import weakref

import pytest

from bundleInspector.reporter import redaction
from bundleInspector.storage import finding_store as storage
from bundleInspector.storage.finding_store import FindingStore
from bundleInspector.storage.models import Report
from tests.fixtures.wpbf_executor_linger import (
    LingeringWorkItems,
    lingering_work_items,
    roomy_default_executor,
)
from tests.test_storage.test_report_streaming import _fixture


def _observed_store(
    tmp_path, monkeypatch: pytest.MonkeyPatch, state: LingeringWorkItems, *, stream: bool,
) -> tuple[FindingStore, list[weakref.ReferenceType[Report]], list[tuple[bool, int]]]:
    snapshots: list[weakref.ReferenceType[Report]] = []
    encodes: list[tuple[bool, int]] = []
    original_snapshot = storage.snapshot_report_for_storage
    store = FindingStore(tmp_path, stream_reports=stream)
    original_encode = store._encode_report_payload

    def snapshot(report: Report) -> Report:
        value = original_snapshot(report)
        snapshots.append(weakref.ref(value))
        return value

    def encode(report: Report) -> bytes:
        encodes.append((snapshots[0]() is not None, state.currently_lingering()))
        return original_encode(report)

    # The instance-level encoder keeps the store on its non-shared preparation path: the path that
    # hands the raw snapshot to ``asyncio.to_thread``.
    monkeypatch.setattr(storage, "snapshot_report_for_storage", snapshot)
    monkeypatch.setattr(store, "_encode_report_payload", encode)
    return store, snapshots, encodes


async def test_stream_store_releases_the_snapshot_before_encoding_while_workers_linger(
    tmp_path, monkeypatch,
):
    async with roomy_default_executor():
        with lingering_work_items() as linger:
            store, snapshots, encodes = _observed_store(tmp_path, monkeypatch, linger, stream=True)
            await store.store_report(_fixture("v1"))

            assert len(snapshots) == 1
            assert encodes, "the stream path never encoded a payload"
            # Every encode ran while the preparation worker still held its finished work item.
            assert all(lingering >= 1 for _alive, lingering in encodes)
            assert [alive for alive, _lingering in encodes] == [False] * len(encodes)
            assert snapshots[0]() is None
    assert linger.held >= 1


async def test_buffered_store_releases_the_snapshot_when_it_returns_while_workers_linger(
    tmp_path, monkeypatch,
):
    async with roomy_default_executor():
        with lingering_work_items() as linger:
            store, snapshots, encodes = _observed_store(tmp_path, monkeypatch, linger, stream=False)
            await store.store_report(_fixture("v1"))

            assert len(snapshots) == 1
            assert encodes, "the buffered path never encoded a payload"
            assert all(lingering >= 1 for _alive, lingering in encodes)
            # Without streaming the snapshot intentionally stays alive through encoding ...
            assert [alive for alive, _lingering in encodes] == [True] * len(encodes)
            # ... and its lifetime ends with the call although finished work items are still held.
            assert linger.currently_lingering() >= 1
            assert snapshots[0]() is None
    assert linger.held >= 1


async def test_shared_stream_path_releases_the_raw_graph_before_signing_while_workers_linger(
    tmp_path, monkeypatch,
):
    # The default (native, staged) path hands the worker an owned snapshot that is spent on
    # consumption; it must stay independent of the same scheduling window.
    raw: list[weakref.ReferenceType[Report]] = []
    signs: list[tuple[bool, int]] = []
    original_capture = redaction._capture_owned_storage_snapshot
    original_sign = storage.sign_prepared_source_redaction_authority

    def capture(report: Report) -> object:
        owned = original_capture(report)
        raw.append(weakref.ref(owned.report))
        return owned

    def sign(*args: object, **kwargs: object) -> object:
        signs.append((raw[0]() is not None, linger.currently_lingering()))
        return original_sign(*args, **kwargs)

    monkeypatch.setattr(redaction, "_capture_owned_storage_snapshot", capture)
    monkeypatch.setattr(storage, "sign_prepared_source_redaction_authority", sign)
    store = FindingStore(tmp_path, stream_reports=True)
    assert storage._supports_staged_report_payload(store)
    async with roomy_default_executor():
        with lingering_work_items() as linger:
            await store.store_report(_fixture("v1"))

            assert len(raw) == 1
            assert signs, "the staged path never signed a payload"
            assert all(lingering >= 1 for _alive, lingering in signs)
            assert [alive for alive, _lingering in signs] == [False] * len(signs)
            assert raw[0]() is None
    assert linger.held >= 1


def test_single_use_hand_off_keeps_no_reference_after_the_value_is_taken():
    class Payload:
        pass

    payload = Payload()
    alive = weakref.ref(payload)
    take = storage._single_use(payload)
    del payload

    taken = take()
    assert taken is alive()
    del taken
    assert alive() is None  # ``take`` is still referenced, but it no longer holds the value
    with pytest.raises(IndexError):
        take()
