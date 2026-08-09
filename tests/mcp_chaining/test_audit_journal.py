from __future__ import annotations

from pathlib import Path

import pytest

from bundleInspector.mcp_server.privileged.audit_journal import (
    AuditJournalTamperError,
    DurableAuditSink,
)
from bundleInspector.mcp_server.privileged.service import AuditEvent
from bundleInspector.storage.atomic import atomic_read_bytes, atomic_write_bytes


def _event(tool: str, timestamp: int) -> AuditEvent:
    return AuditEvent(
        principal_id="alice",
        tool=tool,
        tier="passive-privileged",
        outcome="read",
        analysis_id="priv-analysis-safe",
        input_digest="a" * 32,
        timestamp=timestamp,
    )


def test_audit_chain_survives_restart_and_preserves_order(tmp_path: Path) -> None:
    path = tmp_path / "audit.seal"
    key = b"k" * 32
    first = DurableAuditSink(path=path, key=key)
    first.record(_event("get_analysis_manifest", 1))
    first.record(_event("query_findings", 2))
    head = first.head_digest

    restarted = DurableAuditSink(path=path, key=key)
    records = restarted.records()

    assert [record.sequence for record in records] == [1, 2]
    assert records[1].previous_digest == records[0].current_digest
    assert restarted.head_digest == head


def test_audit_chain_rejects_ciphertext_tamper_on_restart(tmp_path: Path) -> None:
    path = tmp_path / "audit.seal"
    key = b"k" * 32
    sink = DurableAuditSink(path=path, key=key)
    sink.record(_event("get_analysis_manifest", 1))
    payload = bytearray(atomic_read_bytes(path))
    payload[-1] ^= 1
    atomic_write_bytes(path, bytes(payload))

    with pytest.raises(AuditJournalTamperError):
        DurableAuditSink(path=path, key=key)


def test_wrong_key_fails_closed(tmp_path: Path) -> None:
    path = tmp_path / "audit.seal"
    DurableAuditSink(path=path, key=b"a" * 32).record(_event("query_findings", 1))

    with pytest.raises(AuditJournalTamperError):
        DurableAuditSink(path=path, key=b"b" * 32)


def test_audit_file_never_contains_plain_event_values(tmp_path: Path) -> None:
    path = tmp_path / "audit.seal"
    sink = DurableAuditSink(path=path, key=b"k" * 32)
    sink.record(_event("sensitive-tool-name", 1))

    sealed = atomic_read_bytes(path)
    assert b"sensitive-tool-name" not in sealed
    assert b"alice" not in sealed
