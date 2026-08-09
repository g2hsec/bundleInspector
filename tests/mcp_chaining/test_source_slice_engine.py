"""SourceSliceEngine — anchor integrity, coordinate correctness, redaction, and reconstruction limits.

Covers doc 11 VAL-035 (byte<->line index over UTF-8), VAL-037 (cumulative unique-byte budget end to
end), VAL-038 (server-issued anchors, no caller offsets, cross-analysis rejection), and VAL-039
(credentials never cross a slice). The ledger's own reconstruction proof lives in
``test_disclosure_ledger``; here we prove the engine wires bytes to that ledger without leaking.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
from dataclasses import replace
from urllib.parse import unquote

import pytest
from pydantic import ValidationError

from bundleInspector.mcp_server.contract.analysis import AnalysisKind, AnalysisRef
from bundleInspector.mcp_server.contract.canonical import canonical_json_bytes
from bundleInspector.mcp_server.contract.envelopes import AvailabilityState
from bundleInspector.mcp_server.contract.source import (
    CancelPlanView,
    DisclosurePlanItemView,
    DisclosurePlanView,
    RejectedAnchorView,
    SourceSlice,
)
from bundleInspector.mcp_server.privileged import source_slice as source_slice_module
from bundleInspector.mcp_server.privileged.disclosure import (
    PER_CALL_MAX_BYTES,
    SourceDisclosureLedger,
    disclosure_budget,
)
from bundleInspector.mcp_server.privileged.redact import redact_source_slice_bytes
from bundleInspector.mcp_server.privileged.source_slice import (
    COORDINATE_SPACE,
    MAX_CONTEXT_LINES,
    SliceCandidate,
    SourceSliceEngine,
    SourceSliceError,
)
from bundleInspector.reporter.public_view import _SecretReplacementIndex
from bundleInspector.reporter.redaction import REDACTED

KEY = b"source-slice-engine-signing-key-32b!"
ALT_KEY = b"a-completely-different-32byte-key!!!!"
PRINCIPAL = "priv-principal-alpha"
ANALYSIS_A = "priv-analysis-aaaa"
ANALYSIS_B = "priv-analysis-bbbb"
FINDING = "priv-finding-0001"
ANALYSIS_REVISION_A = "analysis-revision-a"
ANALYSIS_REVISION_B = "analysis-revision-b"
PROJECTION_REVISION_A = "projection-revision-a"
PROJECTION_REVISION_B = "projection-revision-b"
UNBOUND_ANALYSIS_REVISION = "unbound-analysis-revision"
UNBOUND_PROJECTION_REVISION = "unbound-projection-revision"
POLICY_REVISION = "policy-revision-a"
CANCEL_IDEMPOTENCY_KEY = "cancel-key-a"


def _analysis_ref(
    analysis_id: str = ANALYSIS_A,
    *,
    analysis_revision: str = UNBOUND_ANALYSIS_REVISION,
    projection_revision: str = UNBOUND_PROJECTION_REVISION,
) -> AnalysisRef:
    return AnalysisRef(
        analysis_id=analysis_id,
        analysis_revision=analysis_revision,
        projection_revision=projection_revision,
        analysis_kind=AnalysisKind.LOCAL,
    )


def _hash(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class FakeProvider:
    """Immutable content-addressed byte source keyed by content hash (mirrors ArtifactStore.get_js)."""

    def __init__(self, blobs: dict[str, bytes]) -> None:
        self._blobs = dict(blobs)

    async def get_source_bytes(self, content_hash: str) -> bytes | None:
        return self._blobs.get(content_hash)


def _line_starts(content: bytes) -> list[int]:
    starts = [0]
    idx = content.find(b"\n")
    while idx != -1:
        starts.append(idx + 1)
        idx = content.find(b"\n", idx + 1)
    return starts


def _engine(
    content: bytes,
    *,
    hard: bool = False,
    key: bytes = KEY,
    principal_id: str = PRINCIPAL,
    policy_revision: str = POLICY_REVISION,
) -> tuple[SourceSliceEngine, str]:
    content_hash = _hash(content)
    provider = FakeProvider({content_hash: content})
    ledger = SourceDisclosureLedger(hard=hard)
    return (
        SourceSliceEngine(
            signing_key=key,
            principal_id=principal_id,
            policy_revision=policy_revision,
            provider=provider,
            ledger=ledger,
        ),
        content_hash,
    )


def _make_doc() -> bytes:
    """~3 KiB fixture (60 lines) so a few-line window fits the ``N // 10`` disclosure budget.

    The credential-bearing lines (3 and 4) carry a known-secret token and a userinfo URI so the
    redaction sweep has something to strip.
    """
    lines = []
    for i in range(1, 61):
        if i == 3:
            lines.append(f"line {i:02d} SECRET=supersecretvalue123 embedded here")
        elif i == 4:
            lines.append(f"line {i:02d} mongodb://admin:hunter2@db.internal/prod")
        else:
            lines.append(f"line {i:02d} content " + "-" * 30)
    return ("\n".join(lines) + "\n").encode("utf-8")


_DOC = _make_doc()


# --- slice redaction unit checks (redact_source_slice_bytes) ------------------------------------


def test_redact_source_slice_bytes_masks_every_overlap_position() -> None:
    secret = "AbCdEf0123456789XyZwVu"  # non-token secret; only the byte-occurrence/index defenses catch it
    reps = ((secret, "[MASK]"),)

    def redact(data: bytes, start: int, end: int) -> str:
        return redact_source_slice_bytes(data, start, end, reps, max_length=16384)

    # Prefix: the span cuts off the tail of the secret (secret extends past `end`).
    data = f'k = "{secret}"; more'.encode()
    s = data.index(secret.encode())
    prefix = redact(data, 0, s + 10)  # includes only the first 10 chars of the secret
    assert secret[:10] not in prefix and 'k = "' in prefix

    # Suffix: the span starts inside the secret (secret starts before `start`).
    suffix = redact(data, s + 10, len(data))  # only the last chars of the secret + trailing
    assert secret[10:] not in suffix and "more" in suffix

    # Interior: the span is strictly inside the secret (neither edge touches a secret boundary).
    interior = redact(data, s + 6, s + 14)
    assert secret[6:14] not in interior

    # Whole: the span contains the entire secret.
    whole = redact(data, 0, len(data))
    assert secret not in whole

    # Clean code with no secret bytes in the span is returned intact (no spurious masking).
    clean = b"const total = price * quantity + tax;\n"
    assert redact(clean, 0, len(clean)) == clean.decode("utf-8")


# --- anchors: server-issued, signed, analysis-bound (VAL-038) -----------------------------------


def test_engine_rejects_short_signing_key() -> None:
    with pytest.raises(ValueError, match="at least 32 bytes"):
        SourceSliceEngine(
            signing_key=b"short",
            principal_id=PRINCIPAL,
            policy_revision=POLICY_REVISION,
            provider=FakeProvider({}),
            ledger=SourceDisclosureLedger(),
        )


@pytest.mark.parametrize(
    ("principal_id", "policy_revision"),
    [
        ("", POLICY_REVISION),
        (PRINCIPAL, ""),
        ("x" * 513, POLICY_REVISION),
        (PRINCIPAL, "\ud800"),
    ],
)
def test_engine_rejects_unbounded_or_invalid_grant_identity(
    principal_id: str,
    policy_revision: str,
) -> None:
    with pytest.raises(ValueError):
        SourceSliceEngine(
            signing_key=KEY,
            principal_id=principal_id,
            policy_revision=policy_revision,
            provider=FakeProvider({}),
            ledger=SourceDisclosureLedger(),
        )


def test_issue_anchor_requires_positive_integer_line() -> None:
    engine, content_hash = _engine(_DOC)
    for bad in (0, -1, True, 1.0, "3"):
        with pytest.raises(SourceSliceError):
            engine.issue_anchor(analysis_id=ANALYSIS_A, content_hash=content_hash, line=bad, finding_id=FINDING)


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("analysis_id", "a" * 161),
        ("analysis_revision", "revision/with/path"),
        ("projection_revision", "projection with space"),
        ("finding_id", "f" * 161),
        ("finding_id", "finding/with/path"),
    ],
)
def test_issue_anchor_rejects_evidence_subjects_that_cannot_reach_the_wire(
    field: str,
    value: str,
) -> None:
    engine, content_hash = _engine(_DOC)
    arguments = {
        "analysis_id": ANALYSIS_A,
        "analysis_revision": ANALYSIS_REVISION_A,
        "projection_revision": PROJECTION_REVISION_A,
        "content_hash": content_hash,
        "line": 3,
        "finding_id": FINDING,
    }
    arguments[field] = value
    with pytest.raises(SourceSliceError):
        engine.issue_anchor(**arguments)


async def test_anchor_round_trips_and_binds_to_its_analysis() -> None:
    engine, content_hash = _engine(_DOC)
    anchor = engine.issue_anchor(analysis_id=ANALYSIS_A, content_hash=content_hash, line=3, finding_id=FINDING)
    # Resolvable under its own analysis.
    view = await engine.plan(
        analysis_id=ANALYSIS_A,
        analysis_ref=_analysis_ref(),
        principal_id=PRINCIPAL,
        candidates=[SliceCandidate(anchor_id=anchor, before_lines=0, after_lines=0)],
        idempotency_key="k",
        now=1000,
    )
    assert len(view.items) == 1
    # Not resolvable under a different analysis (VAL-038 cross-analysis rejection).
    with pytest.raises(SourceSliceError):
        await engine.plan(
            analysis_id=ANALYSIS_B,
            analysis_ref=_analysis_ref(ANALYSIS_B),
            principal_id=PRINCIPAL,
            candidates=[SliceCandidate(anchor_id=anchor, before_lines=0, after_lines=0)],
            idempotency_key="k",
            now=1000,
        )


async def test_default_anchor_binding_cannot_act_as_a_principal_or_policy_wildcard() -> None:
    engine, content_hash = _engine(_DOC)
    anchor = engine.issue_anchor(
        analysis_id=ANALYSIS_A,
        content_hash=content_hash,
        line=3,
        finding_id=FINDING,
    )
    with pytest.raises(SourceSliceError):
        await engine.plan(
            analysis_id=ANALYSIS_A,
            analysis_ref=_analysis_ref(),
            principal_id="other-principal",
            candidates=[SliceCandidate(anchor_id=anchor, before_lines=0, after_lines=0)],
            idempotency_key="must-not-be-a-wildcard",
            now=1000,
        )


async def test_anchor_plan_and_slice_are_bound_to_one_revision_tuple() -> None:
    engine, content_hash = _engine(_DOC)
    anchor = engine.issue_anchor(
        analysis_id=ANALYSIS_A,
        analysis_revision=ANALYSIS_REVISION_A,
        projection_revision=PROJECTION_REVISION_A,
        content_hash=content_hash,
        line=1,
        finding_id=FINDING,
    )
    candidate = SliceCandidate(anchor_id=anchor, before_lines=0, after_lines=0)

    with pytest.raises(SourceSliceError, match="current analysis"):
        await engine.plan(
            analysis_id=ANALYSIS_A,
            analysis_ref=_analysis_ref(
                analysis_revision=ANALYSIS_REVISION_B,
                projection_revision=PROJECTION_REVISION_A,
            ),
            principal_id=PRINCIPAL,
            candidates=[candidate],
            idempotency_key="stale",
            now=1000,
            analysis_revision=ANALYSIS_REVISION_B,
            projection_revision=PROJECTION_REVISION_A,
        )

    plan = await engine.plan(
        analysis_id=ANALYSIS_A,
        analysis_ref=_analysis_ref(
            analysis_revision=ANALYSIS_REVISION_A,
            projection_revision=PROJECTION_REVISION_A,
        ),
        principal_id=PRINCIPAL,
        candidates=[candidate],
        idempotency_key="current",
        now=1000,
        analysis_revision=ANALYSIS_REVISION_A,
        projection_revision=PROJECTION_REVISION_A,
    )
    assert plan.analysis_revision == ANALYSIS_REVISION_A
    assert plan.projection_revision == PROJECTION_REVISION_A
    assert plan.source_revision == engine.source_revision(content_hash)
    item_id = plan.items[0].item_id

    with pytest.raises(SourceSliceError, match="analysis revision is stale"):
        await engine.get_slice(
            analysis_id=ANALYSIS_A,
            analysis_ref=plan.analysis_ref,
            principal_id=PRINCIPAL,
            plan_id=plan.plan_id,
            item_id=item_id,
            replacements=(),
            now=1001,
            analysis_revision=ANALYSIS_REVISION_B,
            projection_revision=PROJECTION_REVISION_A,
        )
    with pytest.raises(SourceSliceError, match="projection revision is stale"):
        engine.cancel(
            analysis_id=ANALYSIS_A,
            analysis_ref=plan.analysis_ref,
            principal_id=PRINCIPAL,
            plan_id=plan.plan_id,
            idempotency_key=CANCEL_IDEMPOTENCY_KEY,
            now=1001,
            analysis_revision=ANALYSIS_REVISION_A,
            projection_revision=PROJECTION_REVISION_B,
        )

    slice_ = await engine.get_slice(
        analysis_id=ANALYSIS_A,
        analysis_ref=plan.analysis_ref,
        principal_id=PRINCIPAL,
        plan_id=plan.plan_id,
        item_id=item_id,
        replacements=(),
        now=1001,
        analysis_revision=ANALYSIS_REVISION_A,
        projection_revision=PROJECTION_REVISION_A,
    )
    assert slice_.analysis_revision == plan.analysis_revision
    assert slice_.projection_revision == plan.projection_revision
    assert slice_.source_revision == plan.source_revision


def test_source_revision_is_content_and_signing_domain_bound() -> None:
    engine, content_hash = _engine(_DOC)
    foreign, _ = _engine(_DOC, key=ALT_KEY)
    assert engine.source_revision(content_hash) != engine.source_revision("f" * 64)
    assert engine.source_revision(content_hash) != foreign.source_revision(content_hash)


async def test_tampered_or_foreign_anchor_is_rejected() -> None:
    engine, content_hash = _engine(_DOC)
    anchor = engine.issue_anchor(analysis_id=ANALYSIS_A, content_hash=content_hash, line=3, finding_id=FINDING)
    flipped = anchor[:-2] + ("AA" if anchor[-2:] != "AA" else "BB")
    foreign_engine, _ = _engine(_DOC, key=ALT_KEY)
    foreign = foreign_engine.issue_anchor(
        analysis_id=ANALYSIS_A, content_hash=content_hash, line=3, finding_id=FINDING
    )
    for bad in (flipped, foreign, "not-base64!!", ""):
        with pytest.raises(SourceSliceError):
            await engine.plan(
                analysis_id=ANALYSIS_A,
                analysis_ref=_analysis_ref(),
                principal_id=PRINCIPAL,
                candidates=[SliceCandidate(anchor_id=bad)],
                idempotency_key="k",
                now=1000,
            )


async def test_anchor_is_aead_opaque_unlinkable_and_restart_compatible() -> None:
    engine, content_hash = _engine(_DOC)
    arguments = {
        "analysis_id": ANALYSIS_A,
        "analysis_revision": ANALYSIS_REVISION_A,
        "projection_revision": PROJECTION_REVISION_A,
        "content_hash": content_hash,
        "line": 3,
        "finding_id": FINDING,
    }
    first = engine.issue_anchor(**arguments)
    second = engine.issue_anchor(**arguments)
    assert first != second

    packed = base64.urlsafe_b64decode(first + "=" * (-len(first) % 4))
    for private_value in (
        content_hash,
        ANALYSIS_A,
        ANALYSIS_REVISION_A,
        PROJECTION_REVISION_A,
        PRINCIPAL,
        POLICY_REVISION,
        FINDING,
    ):
        assert private_value.encode("utf-8") not in packed
        assert private_value not in first
    assert b'"line":3' not in packed
    assert b'{"analysis_id"' not in packed

    restarted, _ = _engine(_DOC)
    view = await restarted.plan(
        analysis_id=ANALYSIS_A,
        analysis_ref=_analysis_ref(
            analysis_revision=ANALYSIS_REVISION_A,
            projection_revision=PROJECTION_REVISION_A,
        ),
        principal_id=PRINCIPAL,
        candidates=[SliceCandidate(anchor_id=first, before_lines=0, after_lines=0)],
        idempotency_key="restart",
        now=1000,
    )
    assert view.items[0].anchor_refs == (first,)


async def test_anchor_rejects_principal_policy_and_legacy_transparent_token() -> None:
    engine, content_hash = _engine(_DOC)
    anchor = engine.issue_anchor(
        analysis_id=ANALYSIS_A,
        analysis_revision=ANALYSIS_REVISION_A,
        projection_revision=PROJECTION_REVISION_A,
        content_hash=content_hash,
        line=3,
        finding_id=FINDING,
    )
    ref = _analysis_ref(
        analysis_revision=ANALYSIS_REVISION_A,
        projection_revision=PROJECTION_REVISION_A,
    )
    with pytest.raises(SourceSliceError):
        await engine.plan(
            analysis_id=ANALYSIS_A,
            analysis_ref=ref,
            principal_id="other-principal",
            candidates=[SliceCandidate(anchor_id=anchor, before_lines=0, after_lines=0)],
            idempotency_key="other-principal",
            now=1000,
        )

    other_policy_engine, _ = _engine(_DOC, policy_revision="other-policy")
    with pytest.raises(SourceSliceError):
        await other_policy_engine.plan(
            analysis_id=ANALYSIS_A,
            analysis_ref=ref,
            principal_id=PRINCIPAL,
            candidates=[SliceCandidate(anchor_id=anchor, before_lines=0, after_lines=0)],
            idempotency_key="other-policy",
            now=1000,
        )

    legacy_payload = canonical_json_bytes(
        {
            "v": 2,
            "analysis_id": ANALYSIS_A,
            "analysis_revision": ANALYSIS_REVISION_A,
            "projection_revision": PROJECTION_REVISION_A,
            "source_revision": engine.source_revision(content_hash),
            "content_hash": content_hash,
            "line": 3,
            "finding_id": FINDING,
        }
    )
    legacy_signature = hmac.new(KEY, legacy_payload, hashlib.sha256).digest()
    legacy = base64.urlsafe_b64encode(legacy_payload + legacy_signature).rstrip(b"=").decode("ascii")
    with pytest.raises(SourceSliceError):
        await engine.plan(
            analysis_id=ANALYSIS_A,
            analysis_ref=ref,
            principal_id=PRINCIPAL,
            candidates=[SliceCandidate(anchor_id=legacy, before_lines=0, after_lines=0)],
            idempotency_key="legacy",
            now=1000,
        )


async def test_anchor_envelope_rejects_nonce_version_encoding_and_size_edges(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    engine, content_hash = _engine(_DOC)
    anchor = engine.issue_anchor(
        analysis_id=ANALYSIS_A,
        content_hash=content_hash,
        line=3,
        finding_id=FINDING,
    )
    packed = base64.urlsafe_b64decode(anchor + "=" * (-len(anchor) % 4))
    malformed = (
        base64.urlsafe_b64encode(bytes([packed[0] ^ 1]) + packed[1:])
        .rstrip(b"=")
        .decode("ascii")
    )
    short_nonce = (
        base64.urlsafe_b64encode(packed[:5] + packed[6:])
        .rstrip(b"=")
        .decode("ascii")
    )
    for invalid in (
        f"{anchor}=",
        malformed,
        short_nonce,
        "A" * 4097,
    ):
        with pytest.raises(SourceSliceError):
            await engine.plan(
                analysis_id=ANALYSIS_A,
                analysis_ref=_analysis_ref(),
                principal_id=PRINCIPAL,
                candidates=[SliceCandidate(anchor_id=invalid)],
                idempotency_key="invalid-envelope",
                now=1000,
            )

    monkeypatch.setattr(source_slice_module.os, "urandom", lambda _size: b"short")
    with pytest.raises(SourceSliceError, match="nonce"):
        engine.issue_anchor(
            analysis_id=ANALYSIS_A,
            content_hash=content_hash,
            line=3,
            finding_id=FINDING,
        )


# --- plan: coordinates, families, artifacts -----------------------------------------------------


async def test_plan_reserves_a_line_aligned_span() -> None:
    engine, content_hash = _engine(_DOC)
    anchor = engine.issue_anchor(analysis_id=ANALYSIS_A, content_hash=content_hash, line=3, finding_id=FINDING)
    view = await engine.plan(
        analysis_id=ANALYSIS_A,
        analysis_ref=_analysis_ref(),
        principal_id=PRINCIPAL,
        candidates=[SliceCandidate(anchor_id=anchor, before_lines=1, after_lines=1)],
        idempotency_key="k",
        now=1000,
    )
    starts = _line_starts(_DOC)
    assert len(view.items) == 1
    item = view.items[0]
    # lines 2..4 -> [start of line 2, start of line 5)
    assert item.byte_start == starts[1]
    assert item.byte_end == starts[4]
    assert item.byte_length == starts[4] - starts[1]
    assert view.total_bytes == len(_DOC)
    assert view.budget_bytes == disclosure_budget(len(_DOC))
    assert view.reserved_bytes == item.byte_length
    assert view.committed_bytes == 0


async def test_plan_rejects_mixed_content_families() -> None:
    doc_a = b"a1\na2\na3\n"
    doc_b = b"b1\nb2\nb3\n"
    hash_a, hash_b = _hash(doc_a), _hash(doc_b)
    provider = FakeProvider({hash_a: doc_a, hash_b: doc_b})
    engine = SourceSliceEngine(
        signing_key=KEY,
        principal_id=PRINCIPAL,
        policy_revision=POLICY_REVISION,
        provider=provider,
        ledger=SourceDisclosureLedger(),
    )
    anchor_a = engine.issue_anchor(analysis_id=ANALYSIS_A, content_hash=hash_a, line=2, finding_id=FINDING)
    anchor_b = engine.issue_anchor(analysis_id=ANALYSIS_A, content_hash=hash_b, line=2, finding_id=FINDING)
    with pytest.raises(SourceSliceError, match="one content family"):
        await engine.plan(
            analysis_id=ANALYSIS_A,
            analysis_ref=_analysis_ref(),
            principal_id=PRINCIPAL,
            candidates=[SliceCandidate(anchor_id=anchor_a), SliceCandidate(anchor_id=anchor_b)],
            idempotency_key="k",
            now=1000,
        )


async def test_plan_fails_when_artifact_is_unavailable() -> None:
    content_hash = _hash(_DOC)
    engine = SourceSliceEngine(
        signing_key=KEY,
        principal_id=PRINCIPAL,
        policy_revision=POLICY_REVISION,
        provider=FakeProvider({}),
        ledger=SourceDisclosureLedger(),
    )
    anchor = engine.issue_anchor(analysis_id=ANALYSIS_A, content_hash=content_hash, line=3, finding_id=FINDING)
    with pytest.raises(SourceSliceError, match="unavailable"):
        await engine.plan(
            analysis_id=ANALYSIS_A,
            analysis_ref=_analysis_ref(),
            principal_id=PRINCIPAL,
            candidates=[SliceCandidate(anchor_id=anchor)],
            idempotency_key="k",
            now=1000,
        )


async def test_out_of_range_line_is_soft_rejected_alongside_a_valid_anchor() -> None:
    engine, content_hash = _engine(_DOC)
    good = engine.issue_anchor(analysis_id=ANALYSIS_A, content_hash=content_hash, line=2, finding_id=FINDING)
    oor = engine.issue_anchor(analysis_id=ANALYSIS_A, content_hash=content_hash, line=9999, finding_id=FINDING)
    view = await engine.plan(
        analysis_id=ANALYSIS_A,
        analysis_ref=_analysis_ref(),
        principal_id=PRINCIPAL,
        candidates=[SliceCandidate(anchor_id=good, before_lines=0, after_lines=0), SliceCandidate(anchor_id=oor)],
        idempotency_key="k",
        now=1000,
    )
    assert len(view.items) == 1
    assert any(r.anchor_ref == oor and r.reason == "INVALID_SPAN" for r in view.rejected)


async def test_all_anchors_out_of_range_fails_whole_call() -> None:
    engine, content_hash = _engine(_DOC)
    oor = engine.issue_anchor(analysis_id=ANALYSIS_A, content_hash=content_hash, line=9999, finding_id=FINDING)
    with pytest.raises(SourceSliceError, match="non-empty span"):
        await engine.plan(
            analysis_id=ANALYSIS_A,
            analysis_ref=_analysis_ref(),
            principal_id=PRINCIPAL,
            candidates=[SliceCandidate(anchor_id=oor)],
            idempotency_key="k",
            now=1000,
        )


async def test_plan_is_idempotent_by_signature() -> None:
    engine, content_hash = _engine(_DOC)
    anchor = engine.issue_anchor(analysis_id=ANALYSIS_A, content_hash=content_hash, line=3, finding_id=FINDING)
    kwargs = {
        "analysis_id": ANALYSIS_A,
        "analysis_ref": _analysis_ref(),
        "principal_id": PRINCIPAL,
        "candidates": [SliceCandidate(anchor_id=anchor)],
        "idempotency_key": "same",
        "now": 1000,
    }
    first = await engine.plan(**kwargs)
    second = await engine.plan(**kwargs)
    assert first.plan_id == second.plan_id


async def test_purpose_code_is_bound_to_exact_idempotent_request_identity() -> None:
    engine, content_hash = _engine(_DOC)
    anchor = engine.issue_anchor(
        analysis_id=ANALYSIS_A,
        content_hash=content_hash,
        line=3,
        finding_id=FINDING,
    )
    arguments = {
        "analysis_id": ANALYSIS_A,
        "analysis_ref": _analysis_ref(),
        "principal_id": PRINCIPAL,
        "candidates": [
            SliceCandidate(
                anchor_id=anchor,
                before_lines=0,
                after_lines=0,
                purpose_code="review-a",
            )
        ],
        "idempotency_key": "purpose-key",
        "now": 1000,
    }
    first = await engine.plan(**arguments)
    assert await engine.plan(**arguments) == first

    changed = dict(arguments)
    changed["candidates"] = [
        SliceCandidate(
            anchor_id=anchor,
            before_lines=0,
            after_lines=0,
            purpose_code="review-b",
        )
    ]
    with pytest.raises(SourceSliceError, match="reserved"):
        await engine.plan(**changed)


@pytest.mark.parametrize("purpose_code", ["", "audit\n", "x" * 161])
async def test_engine_rejects_invalid_purpose_tokens(purpose_code: str) -> None:
    engine, content_hash = _engine(_DOC)
    anchor = engine.issue_anchor(
        analysis_id=ANALYSIS_A,
        content_hash=content_hash,
        line=3,
        finding_id=FINDING,
    )
    with pytest.raises(SourceSliceError, match="purpose"):
        await engine.plan(
            analysis_id=ANALYSIS_A,
            analysis_ref=_analysis_ref(),
            principal_id=PRINCIPAL,
            candidates=[SliceCandidate(anchor_id=anchor, purpose_code=purpose_code)],
            idempotency_key="invalid-purpose",
            now=1000,
        )


async def test_same_span_different_anchor_is_not_an_idempotent_replay() -> None:
    engine, content_hash = _engine(_DOC)
    first_anchor = engine.issue_anchor(
        analysis_id=ANALYSIS_A,
        content_hash=content_hash,
        line=3,
        finding_id="finding-a",
    )
    second_anchor = engine.issue_anchor(
        analysis_id=ANALYSIS_A,
        content_hash=content_hash,
        line=3,
        finding_id="finding-b",
    )
    await engine.plan(
        analysis_id=ANALYSIS_A,
        analysis_ref=_analysis_ref(),
        principal_id=PRINCIPAL,
        candidates=[SliceCandidate(anchor_id=first_anchor, before_lines=0, after_lines=0)],
        idempotency_key="same-key",
        now=1000,
    )
    with pytest.raises(SourceSliceError, match="reserved"):
        await engine.plan(
            analysis_id=ANALYSIS_A,
            analysis_ref=_analysis_ref(),
            principal_id=PRINCIPAL,
            candidates=[SliceCandidate(anchor_id=second_anchor, before_lines=0, after_lines=0)],
            idempotency_key="same-key",
            now=1001,
        )


async def test_exact_replay_with_a_soft_rejected_anchor_is_identical() -> None:
    engine, content_hash = _engine(_DOC)
    valid = engine.issue_anchor(
        analysis_id=ANALYSIS_A,
        content_hash=content_hash,
        line=3,
        finding_id="finding-valid",
    )
    invalid = engine.issue_anchor(
        analysis_id=ANALYSIS_A,
        content_hash=content_hash,
        line=9_999,
        finding_id="finding-invalid",
    )
    arguments = {
        "analysis_id": ANALYSIS_A,
        "analysis_ref": _analysis_ref(),
        "principal_id": PRINCIPAL,
        "candidates": [
            SliceCandidate(anchor_id=valid, before_lines=0, after_lines=0),
            SliceCandidate(anchor_id=invalid, before_lines=0, after_lines=0),
        ],
        "idempotency_key": "soft-replay",
        "now": 1000,
    }
    first = await engine.plan(**arguments)
    second = await engine.plan(**arguments)
    assert second == first
    assert [item.anchor_ref for item in second.rejected] == [invalid]


@pytest.mark.parametrize("change", ["remove", "replace", "add"])
async def test_soft_rejected_candidate_changes_conflict_with_the_active_idempotency_key(
    change: str,
) -> None:
    engine, content_hash = _engine(_DOC)
    valid = engine.issue_anchor(
        analysis_id=ANALYSIS_A,
        content_hash=content_hash,
        line=3,
        finding_id="finding-valid",
    )
    invalid = engine.issue_anchor(
        analysis_id=ANALYSIS_A,
        content_hash=content_hash,
        line=9_999,
        finding_id="finding-invalid",
    )
    other_invalid = engine.issue_anchor(
        analysis_id=ANALYSIS_A,
        content_hash=content_hash,
        line=9_998,
        finding_id="finding-other-invalid",
    )
    await engine.plan(
        analysis_id=ANALYSIS_A,
        analysis_ref=_analysis_ref(),
        principal_id=PRINCIPAL,
        candidates=[
            SliceCandidate(anchor_id=valid, before_lines=0, after_lines=0),
            SliceCandidate(anchor_id=invalid, before_lines=0, after_lines=0),
        ],
        idempotency_key="soft-conflict",
        now=1000,
    )
    changed = [SliceCandidate(anchor_id=valid, before_lines=0, after_lines=0)]
    if change == "replace":
        changed.append(
            SliceCandidate(anchor_id=other_invalid, before_lines=0, after_lines=0)
        )
    elif change == "add":
        changed.extend(
            [
                SliceCandidate(anchor_id=invalid, before_lines=0, after_lines=0),
                SliceCandidate(anchor_id=other_invalid, before_lines=0, after_lines=0),
            ]
        )
    with pytest.raises(SourceSliceError, match="reserved"):
        await engine.plan(
            analysis_id=ANALYSIS_A,
            analysis_ref=_analysis_ref(),
            principal_id=PRINCIPAL,
            candidates=changed,
            idempotency_key="soft-conflict",
            now=1001,
        )


# --- slices: content, coordinates, budget commit ------------------------------------------------


async def _plan_one(engine: SourceSliceEngine, anchor: str, *, before: int = 1, after: int = 1, now: int = 1000):
    view = await engine.plan(
        analysis_id=ANALYSIS_A,
        analysis_ref=_analysis_ref(),
        principal_id=PRINCIPAL,
        candidates=[SliceCandidate(anchor_id=anchor, before_lines=before, after_lines=after)],
        idempotency_key="k",
        now=now,
    )
    assert view.items, "expected a reserved item"
    return view, view.items[0].item_id


async def test_get_slice_returns_exact_line_text_and_commits_budget() -> None:
    engine, content_hash = _engine(_DOC)
    anchor = engine.issue_anchor(analysis_id=ANALYSIS_A, content_hash=content_hash, line=1, finding_id=FINDING)
    view, item_id = await _plan_one(engine, anchor, before=0, after=1)
    slice_ = await engine.get_slice(
        analysis_id=ANALYSIS_A,
        analysis_ref=view.analysis_ref,
        principal_id=PRINCIPAL,
        plan_id=view.plan_id,
        item_id=item_id,
        replacements=(),
        now=1001,
    )
    assert isinstance(slice_, SourceSlice)
    assert slice_.text == _DOC[: _line_starts(_DOC)[2]].decode("utf-8")  # lines 1..2, byte-exact
    assert slice_.coordinate_space == COORDINATE_SPACE
    assert slice_.start_line == 1
    assert slice_.end_line == 2
    assert slice_.byte_start == 0
    assert slice_.byte_end == _line_starts(_DOC)[2]
    assert slice_.redacted is False
    assert slice_.truncated is False
    assert slice_.analysis_ref == view.analysis_ref
    assert slice_.disclosure_plan_id == view.plan_id
    assert slice_.item_id == item_id
    # Budget was committed before the text was serialized.
    assert slice_.disclosure_committed_bytes == slice_.byte_length
    assert engine._ledger.committed_bytes(PRINCIPAL, content_hash) == slice_.byte_length


async def test_scoped_digest_is_not_an_unkeyed_known_source_dictionary_oracle() -> None:
    actual = (
        "const password = 'password1';\n"
        + "\n".join(f"const padding_{index} = '{index:04d}-padding-padding';" for index in range(100))
        + "\n"
    ).encode("utf-8")
    alternate = actual.replace(b"password1", b"password2")
    engine, content_hash = _engine(actual)
    anchor = engine.issue_anchor(
        analysis_id=ANALYSIS_A,
        content_hash=content_hash,
        line=1,
        finding_id=FINDING,
    )
    view, item_id = await _plan_one(engine, anchor, before=0, after=0)
    slice_ = await engine.get_slice(
        analysis_id=ANALYSIS_A,
        analysis_ref=view.analysis_ref,
        principal_id=PRINCIPAL,
        plan_id=view.plan_id,
        item_id=item_id,
        replacements=(("password1", "[MASKED]"),),
        now=1001,
    )
    plan = engine._plans[view.plan_id]

    def public_candidate(candidate: bytes) -> str:
        return hashlib.sha256(
            canonical_json_bytes(
                {
                    "analysis_id": plan.analysis_id,
                    "analysis_revision": plan.analysis_revision,
                    "projection_revision": plan.projection_revision,
                    "source_revision": plan.source_revision,
                    "content_hash": hashlib.sha256(candidate).hexdigest(),
                    "start": slice_.byte_start,
                    "end": slice_.byte_end,
                    "text_sha256": hashlib.sha256(slice_.text.encode("utf-8")).hexdigest(),
                }
            )
        ).hexdigest()[:32]

    assert slice_.scoped_digest not in {
        public_candidate(actual),
        public_candidate(alternate),
    }


async def test_scoped_digest_binds_every_disclosure_identity_dimension() -> None:
    engine, content_hash = _engine(_DOC)
    anchor = engine.issue_anchor(
        analysis_id=ANALYSIS_A,
        content_hash=content_hash,
        line=1,
        finding_id=FINDING,
    )
    view, item_id = await _plan_one(engine, anchor, before=0, after=0)
    slice_ = await engine.get_slice(
        analysis_id=ANALYSIS_A,
        analysis_ref=view.analysis_ref,
        principal_id=PRINCIPAL,
        plan_id=view.plan_id,
        item_id=item_id,
        replacements=(),
        now=1001,
    )
    plan = engine._plans[view.plan_id]
    arguments = {
        "plan_id": view.plan_id,
        "item_id": item_id,
        "start": slice_.byte_start,
        "end": slice_.byte_end,
        "text": slice_.text,
    }
    exact = engine._scoped_digest(plan, **arguments)
    assert exact == slice_.scoped_digest
    assert engine._scoped_digest(plan, **arguments) == exact
    assert engine._scoped_digest(
        replace(plan, principal_id="other-principal"),
        **arguments,
    ) != exact
    assert engine._scoped_digest(
        replace(plan, analysis_id=ANALYSIS_B),
        **arguments,
    ) != exact
    assert engine._scoped_digest(
        replace(plan, content_hash="f" * 64),
        **arguments,
    ) != exact
    assert engine._scoped_digest(plan, **{**arguments, "plan_id": "other-plan"}) != exact
    assert engine._scoped_digest(plan, **{**arguments, "item_id": "other-item"}) != exact
    assert engine._scoped_digest(plan, **{**arguments, "start": slice_.byte_start + 1}) != exact
    assert engine._scoped_digest(plan, **{**arguments, "text": f"{slice_.text}x"}) != exact
    foreign, _ = _engine(_DOC, key=ALT_KEY)
    assert foreign._scoped_digest(plan, **arguments) != exact


async def test_slice_redacts_every_credential_family() -> None:
    engine, content_hash = _engine(_DOC)
    # Anchor on the SECRET line, widen to also cover the mongodb URI line.
    anchor = engine.issue_anchor(analysis_id=ANALYSIS_A, content_hash=content_hash, line=3, finding_id=FINDING)
    view, item_id = await _plan_one(engine, anchor, before=0, after=1, now=1000)
    slice_ = await engine.get_slice(
        analysis_id=ANALYSIS_A,
        analysis_ref=view.analysis_ref,
        principal_id=PRINCIPAL,
        plan_id=view.plan_id,
        item_id=item_id,
        replacements=(("supersecretvalue123", "[MASK]"),),
        now=1001,
    )
    assert "supersecretvalue123" not in slice_.text  # known-secret replacement
    assert "hunter2" not in slice_.text  # scheme-agnostic userinfo strip
    assert "admin:hunter2@" not in slice_.text
    assert slice_.redacted is True


async def test_secret_straddling_the_byte_cut_is_masked() -> None:
    # A detected secret cut by the per-call byte cap leaves only a raw PREFIX in the bytes; the
    # whole-string replacement index cannot match a partial, so byte-occurrence masking must blank the
    # secret's overlap with the span (VAL-039 stays absolute for cut slices). The secret is non-token so
    # ONLY the byte-occurrence masking (not redact_text's patterns) can catch it.
    secret = "Zx9Qw7Rt2Vb8Nm4Kp6Lc1Yd3Fg5Hj0Ss"
    lines = [f"var v{i:02d} = padding_padding_padding_{i:02d}" for i in range(1, 61)]
    prefix = 'const apiKey = "'
    lines[9] = f'{prefix}{secret}"  // detected here'  # line 10
    content = ("\n".join(lines) + "\n").encode("utf-8")
    engine, content_hash = _engine(content)
    anchor = engine.issue_anchor(analysis_id=ANALYSIS_A, content_hash=content_hash, line=10, finding_id=FINDING)
    cut = len(prefix) + 8  # cut 8 chars into the 33-char secret
    view = await engine.plan(
        analysis_id=ANALYSIS_A,
        analysis_ref=_analysis_ref(),
        principal_id=PRINCIPAL,
        candidates=[SliceCandidate(anchor_id=anchor, before_lines=0, after_lines=0, max_bytes=cut)],
        idempotency_key="k",
        now=1000,
    )
    assert view.items
    slice_ = await engine.get_slice(
        analysis_id=ANALYSIS_A, analysis_ref=view.analysis_ref,
        principal_id=PRINCIPAL, plan_id=view.plan_id,
        item_id=view.items[0].item_id, replacements=((secret, "[MASK]"),), now=1001,
    )
    assert slice_.truncated is True
    assert secret[:8] not in slice_.text  # the cut secret prefix must never leak
    assert secret not in slice_.text
    assert slice_.redacted is True
    assert 'const apiKey = "' in slice_.text  # surrounding code is retained


async def test_percent_encoded_secret_straddling_the_engine_byte_cut_is_masked() -> None:
    secret = "CaseSensitiveCredentialValue123"
    encoded = "".join(f"%{byte:02X}" for byte in secret.encode("utf-8"))
    content = encoded.encode("ascii") + b"\n" + (b"padding_padding_padding\n" * 64)
    engine, content_hash = _engine(content)
    anchor = engine.issue_anchor(
        analysis_id=ANALYSIS_A,
        content_hash=content_hash,
        line=1,
        finding_id=FINDING,
    )
    view = await engine.plan(
        analysis_id=ANALYSIS_A,
        analysis_ref=_analysis_ref(),
        principal_id=PRINCIPAL,
        candidates=[
            SliceCandidate(
                anchor_id=anchor,
                before_lines=0,
                after_lines=0,
                max_bytes=30,
            )
        ],
        idempotency_key="encoded-cut",
        now=1000,
    )
    assert len(content) == 1_630
    assert len(view.items) == 1
    assert (
        view.items[0].byte_start,
        view.items[0].byte_end,
        view.items[0].byte_length,
    ) == (0, 30, 30)

    slice_ = await engine.get_slice(
        analysis_id=ANALYSIS_A,
        analysis_ref=view.analysis_ref,
        principal_id=PRINCIPAL,
        plan_id=view.plan_id,
        item_id=view.items[0].item_id,
        replacements=_SecretReplacementIndex(((secret, "[MASKED]"),)),
        now=1001,
    )

    assert slice_.text == REDACTED
    assert "CaseSensit" not in unquote(slice_.text, errors="strict")
    assert slice_.redacted is True
    assert slice_.truncated is True
    assert (slice_.byte_start, slice_.byte_end, slice_.byte_length) == (0, 30, 30)
    assert slice_.disclosure_committed_bytes == 30
    assert slice_.disclosure_remaining_bytes == 133
    assert engine._ledger.committed_bytes(PRINCIPAL, content_hash) == 30


async def test_required_protected_content_family_fails_before_ledger_commit() -> None:
    secret = "AKIAABCDEFGHIJKLMNOP"
    spelling = rb"\x41KIAABCDEFGHIJKLMNOP"
    content = (
        b'const key="' + spelling + b'";\n'
        + b"padding_padding_padding_padding\n" * 64
    )
    engine, content_hash = _engine(content)
    anchor = engine.issue_anchor(
        analysis_id=ANALYSIS_A,
        content_hash=content_hash,
        line=1,
        finding_id=FINDING,
    )
    view = await engine.plan(
        analysis_id=ANALYSIS_A,
        analysis_ref=_analysis_ref(),
        principal_id=PRINCIPAL,
        candidates=[
            SliceCandidate(
                anchor_id=anchor,
                before_lines=0,
                after_lines=0,
                max_bytes=128,
            )
        ],
        idempotency_key="protected-family-missing",
        now=1000,
    )

    with pytest.raises(
        SourceSliceError,
        match="lacks the planned content family",
    ):
        await engine.get_slice(
            analysis_id=ANALYSIS_A,
            analysis_ref=view.analysis_ref,
            principal_id=PRINCIPAL,
            plan_id=view.plan_id,
            item_id=view.items[0].item_id,
            replacements=_SecretReplacementIndex(((secret, REDACTED),)),
            now=1001,
            protected_intervals_by_content_hash={},
            require_protected_content_family=True,
        )

    assert engine._ledger.committed_bytes(PRINCIPAL, content_hash) == 0


async def test_engine_applies_authenticated_intervals_without_changing_charge() -> None:
    secret = "AKIAABCDEFGHIJKLMNOP"
    spelling = rb"\x41KIAABCDEFGHIJKLMNOP"
    content = (
        b'const key="' + spelling + b'";\n'
        + b"padding_padding_padding_padding\n" * 64
    )
    engine, content_hash = _engine(content)
    interval_start = content.index(spelling)
    interval_end = interval_start + len(spelling)
    anchor = engine.issue_anchor(
        analysis_id=ANALYSIS_A,
        content_hash=content_hash,
        line=1,
        finding_id=FINDING,
    )
    view = await engine.plan(
        analysis_id=ANALYSIS_A,
        analysis_ref=_analysis_ref(),
        principal_id=PRINCIPAL,
        candidates=[
            SliceCandidate(
                anchor_id=anchor,
                before_lines=0,
                after_lines=0,
                max_bytes=128,
            )
        ],
        idempotency_key="protected-family-present",
        now=1000,
    )
    item = view.items[0]

    source_slice = await engine.get_slice(
        analysis_id=ANALYSIS_A,
        analysis_ref=view.analysis_ref,
        principal_id=PRINCIPAL,
        plan_id=view.plan_id,
        item_id=item.item_id,
        replacements=_SecretReplacementIndex(((secret, REDACTED),)),
        now=1001,
        protected_intervals_by_content_hash={
            content_hash: ((interval_start, interval_end),)
        },
        require_protected_content_family=True,
    )

    assert spelling.decode("ascii") not in source_slice.text
    assert secret not in source_slice.text
    assert source_slice.redacted is True
    assert source_slice.disclosure_committed_bytes == item.byte_length
    assert engine._ledger.committed_bytes(PRINCIPAL, content_hash) == item.byte_length


async def test_long_partial_secret_over_512_chars_is_masked() -> None:
    # A minified bundle can inline a very long secret (PEM key ~1700 chars, long token). If the byte cut
    # lands >512 chars into it, the surviving prefix must still be fully masked (the boundary overlap is
    # linear/uncapped). Regression for the round-2 defect where a 512-char scan cap let long partials leak.
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
    secret = "".join(alphabet[(i * 37 + 11) % 62] for i in range(800))  # 800-char, non-token secret
    pad = [f"var x{i:03d} = {'p' * 60}" for i in range(1, 101)]  # ~7.9 KiB so the budget admits a ~617 B slice
    prefix = 'const longKey = "'
    pad[9] = f'{prefix}{secret}"  // k'  # line 10
    content = ("\n".join(pad) + "\n").encode("utf-8")
    engine, content_hash = _engine(content)
    anchor = engine.issue_anchor(analysis_id=ANALYSIS_A, content_hash=content_hash, line=10, finding_id=FINDING)
    cut = len(prefix) + 600  # cut 600 chars into the 800-char secret
    view = await engine.plan(
        analysis_id=ANALYSIS_A, analysis_ref=_analysis_ref(), principal_id=PRINCIPAL,
        candidates=[SliceCandidate(anchor_id=anchor, before_lines=0, after_lines=0, max_bytes=cut)],
        idempotency_key="k", now=1000,
    )
    assert view.items
    slice_ = await engine.get_slice(
        analysis_id=ANALYSIS_A, analysis_ref=view.analysis_ref,
        principal_id=PRINCIPAL, plan_id=view.plan_id,
        item_id=view.items[0].item_id, replacements=((secret, "[MASK]"),), now=1001,
    )
    assert secret[:600] not in slice_.text  # the whole 600-char surviving prefix is masked
    assert secret[:100] not in slice_.text  # not even a 100-char chunk of it survives
    assert slice_.redacted is True


async def test_interior_of_multiline_secret_is_masked() -> None:
    # A multi-line secret (e.g. a PEM key) can be sliced on a strictly INTERIOR line (neither the first
    # nor last line of the secret), which is neither a prefix nor a suffix. Byte-occurrence masking must
    # still blank it (VAL-039). Regression for the round-3 interior-fragment defect.
    body = [
        "-----BEGIN PRIVATE KEY-----",
        "MIIByyyLINE1AAAAAAAAAAAAAAAAAA",
        "MIIByyyLINE2BBBBBBBBBBBBBBBBBB",
        "MIIByyyLINE3CCCCCCCCCCCCCCCCCC",
        "-----END PRIVATE KEY-----",
    ]
    secret = "\n".join(body)  # multi-line secret spanning 5 lines
    pad = [f"var x{i:03d} = {'p' * 40}" for i in range(1, 61)]
    for offset, line in enumerate(body):
        pad[9 + offset] = line  # secret occupies file lines 10..14
    content = ("\n".join(pad) + "\n").encode("utf-8")
    engine, content_hash = _engine(content)
    anchor = engine.issue_anchor(analysis_id=ANALYSIS_A, content_hash=content_hash, line=12, finding_id=FINDING)
    view, item_id = await _plan_one(engine, anchor, before=0, after=0)  # exactly the interior line 12
    slice_ = await engine.get_slice(
        analysis_id=ANALYSIS_A, analysis_ref=view.analysis_ref,
        principal_id=PRINCIPAL, plan_id=view.plan_id,
        item_id=item_id, replacements=((secret, "[MASK]"),), now=1001,
    )
    assert "MIIByyyLINE2" not in slice_.text  # interior credential bytes are masked
    assert "BBBBBBBB" not in slice_.text
    assert slice_.redacted is True


async def test_too_many_outstanding_plans_is_a_sourceslice_error() -> None:
    # A ledger DisclosureError (e.g. outstanding-plan limit) must collapse to SourceSliceError so the
    # service maps it to the one indistinguishable PassiveResourceUnavailable + a denial audit.
    engine, content_hash = _engine(_DOC)  # default (non-hard) => max 1 outstanding plan
    a1 = engine.issue_anchor(analysis_id=ANALYSIS_A, content_hash=content_hash, line=3, finding_id=FINDING)
    a2 = engine.issue_anchor(analysis_id=ANALYSIS_A, content_hash=content_hash, line=6, finding_id=FINDING)
    await engine.plan(
        analysis_id=ANALYSIS_A, analysis_ref=_analysis_ref(), principal_id=PRINCIPAL,
        candidates=[SliceCandidate(anchor_id=a1, before_lines=1, after_lines=1)],
        idempotency_key="k1", now=1000,
    )
    with pytest.raises(SourceSliceError):
        await engine.plan(
            analysis_id=ANALYSIS_A, analysis_ref=_analysis_ref(), principal_id=PRINCIPAL,
            candidates=[SliceCandidate(anchor_id=a2, before_lines=1, after_lines=1)],
            idempotency_key="k2", now=1000,
        )


async def test_slice_plan_is_bound_to_analysis_and_principal() -> None:
    engine, content_hash = _engine(_DOC)
    anchor = engine.issue_anchor(analysis_id=ANALYSIS_A, content_hash=content_hash, line=3, finding_id=FINDING)
    view, item_id = await _plan_one(engine, anchor)
    for analysis, principal in ((ANALYSIS_B, PRINCIPAL), (ANALYSIS_A, "priv-principal-other")):
        with pytest.raises(SourceSliceError):
            await engine.get_slice(
                analysis_id=analysis,
                analysis_ref=_analysis_ref(analysis),
                principal_id=principal,
                plan_id=view.plan_id,
                item_id=item_id,
                replacements=(),
                now=1001,
            )


async def test_get_slice_unknown_item_or_plan_fails() -> None:
    engine, content_hash = _engine(_DOC)
    anchor = engine.issue_anchor(analysis_id=ANALYSIS_A, content_hash=content_hash, line=3, finding_id=FINDING)
    view, item_id = await _plan_one(engine, anchor)
    with pytest.raises(SourceSliceError):
        await engine.get_slice(
            analysis_id=ANALYSIS_A, analysis_ref=view.analysis_ref,
            principal_id=PRINCIPAL, plan_id=view.plan_id,
            item_id="slice-does-not-exist", replacements=(), now=1001,
        )
    with pytest.raises(SourceSliceError):
        await engine.get_slice(
            analysis_id=ANALYSIS_A, analysis_ref=view.analysis_ref,
            principal_id=PRINCIPAL, plan_id="disclosure-nope",
            item_id=item_id, replacements=(), now=1001,
        )


# --- cancel -------------------------------------------------------------------------------------


async def test_cancel_releases_uncommitted_and_forbids_further_slices() -> None:
    engine, content_hash = _engine(_DOC)
    anchor = engine.issue_anchor(analysis_id=ANALYSIS_A, content_hash=content_hash, line=3, finding_id=FINDING)
    view, item_id = await _plan_one(engine, anchor, before=1, after=1)
    reserved = view.items[0].byte_length
    result = engine.cancel(
        analysis_id=ANALYSIS_A,
        analysis_ref=view.analysis_ref,
        principal_id=PRINCIPAL,
        plan_id=view.plan_id,
        idempotency_key=CANCEL_IDEMPOTENCY_KEY,
        now=1001,
    )
    assert result.analysis_ref == view.analysis_ref
    assert result.released_uncommitted_bytes == reserved
    assert result.retained_committed_bytes == 0
    assert engine._ledger.committed_bytes(PRINCIPAL, content_hash) == 0
    with pytest.raises(SourceSliceError):
        await engine.get_slice(
            analysis_id=ANALYSIS_A, analysis_ref=view.analysis_ref,
            principal_id=PRINCIPAL, plan_id=view.plan_id,
            item_id=item_id, replacements=(), now=1002,
        )


async def test_cancel_after_slice_retains_committed_bytes() -> None:
    engine, content_hash = _engine(_DOC)
    anchor = engine.issue_anchor(analysis_id=ANALYSIS_A, content_hash=content_hash, line=3, finding_id=FINDING)
    view, item_id = await _plan_one(engine, anchor, before=1, after=1)
    slice_ = await engine.get_slice(
        analysis_id=ANALYSIS_A, analysis_ref=view.analysis_ref,
        principal_id=PRINCIPAL, plan_id=view.plan_id,
        item_id=item_id, replacements=(), now=1001,
    )
    result = engine.cancel(
        analysis_id=ANALYSIS_A,
        analysis_ref=view.analysis_ref,
        principal_id=PRINCIPAL,
        plan_id=view.plan_id,
        idempotency_key=CANCEL_IDEMPOTENCY_KEY,
        now=1002,
    )
    assert result.retained_committed_bytes == slice_.byte_length
    assert result.released_uncommitted_bytes == 0
    assert engine._ledger.committed_bytes(PRINCIPAL, content_hash) == slice_.byte_length


async def test_cancel_bound_to_analysis() -> None:
    engine, content_hash = _engine(_DOC)
    anchor = engine.issue_anchor(analysis_id=ANALYSIS_A, content_hash=content_hash, line=3, finding_id=FINDING)
    view, _item_id = await _plan_one(engine, anchor)
    with pytest.raises(SourceSliceError):
        engine.cancel(
            analysis_id=ANALYSIS_B,
            analysis_ref=_analysis_ref(ANALYSIS_B),
            principal_id=PRINCIPAL,
            plan_id=view.plan_id,
            idempotency_key=CANCEL_IDEMPOTENCY_KEY,
            now=1001,
        )


@pytest.mark.parametrize(
    "idempotency_key",
    [
        "",
        "contains whitespace",
        "non-ascii-key-\ud55c",
        "a" * 129,
    ],
)
async def test_cancel_rejects_invalid_idempotency_key_without_consuming_plan(
    idempotency_key: str,
) -> None:
    engine, content_hash = _engine(_DOC)
    anchor = engine.issue_anchor(
        analysis_id=ANALYSIS_A,
        content_hash=content_hash,
        line=3,
        finding_id=FINDING,
    )
    view, _item_id = await _plan_one(engine, anchor)

    with pytest.raises(SourceSliceError, match="idempotency key is invalid"):
        engine.cancel(
            analysis_id=ANALYSIS_A,
            analysis_ref=view.analysis_ref,
            principal_id=PRINCIPAL,
            plan_id=view.plan_id,
            idempotency_key=idempotency_key,
            now=1001,
        )

    assert view.plan_id in engine._plans
    assert view.plan_id not in engine._canceled


async def test_cancel_is_idempotent_and_replay_stays_analysis_bound() -> None:
    engine, content_hash = _engine(_DOC)
    anchor = engine.issue_anchor(analysis_id=ANALYSIS_A, content_hash=content_hash, line=3, finding_id=FINDING)
    view, _item_id = await _plan_one(engine, anchor, before=1, after=1)
    first = engine.cancel(
        analysis_id=ANALYSIS_A,
        analysis_ref=view.analysis_ref,
        principal_id=PRINCIPAL,
        plan_id=view.plan_id,
        idempotency_key=CANCEL_IDEMPOTENCY_KEY,
        now=1001,
    )
    second = engine.cancel(
        analysis_id=ANALYSIS_A,
        analysis_ref=view.analysis_ref,
        principal_id=PRINCIPAL,
        plan_id=view.plan_id,
        idempotency_key=CANCEL_IDEMPOTENCY_KEY,
        now=1005,
    )
    assert second == first  # a repeated cancel returns the identical terminal result
    assert CANCEL_IDEMPOTENCY_KEY not in repr(engine._canceled)
    terminal = engine._canceled[view.plan_id]
    assert isinstance(terminal.cancel_idempotency_digest, bytes)
    assert len(terminal.cancel_idempotency_digest) == hashlib.sha256().digest_size
    with pytest.raises(SourceSliceError):
        engine.cancel(
            analysis_id=ANALYSIS_A,
            analysis_ref=view.analysis_ref,
            principal_id=PRINCIPAL,
            plan_id=view.plan_id,
            idempotency_key="changed-cancel-key",
            now=1005,
        )
    # The cached terminal result is still guarded by analysis + principal.
    with pytest.raises(SourceSliceError):
        engine.cancel(
            analysis_id=ANALYSIS_B,
            analysis_ref=_analysis_ref(ANALYSIS_B),
            principal_id=PRINCIPAL,
            plan_id=view.plan_id,
            idempotency_key=CANCEL_IDEMPOTENCY_KEY,
            now=1006,
        )
    with pytest.raises(SourceSliceError):
        engine.cancel(
            analysis_id=ANALYSIS_A,
            analysis_ref=view.analysis_ref,
            principal_id="priv-principal-other",
            plan_id=view.plan_id,
            idempotency_key=CANCEL_IDEMPOTENCY_KEY,
            now=1007,
        )
    with pytest.raises(SourceSliceError):
        engine.cancel(
            analysis_id=ANALYSIS_A,
            analysis_ref=view.analysis_ref,
            principal_id=PRINCIPAL,
            plan_id=view.plan_id,
            idempotency_key=CANCEL_IDEMPOTENCY_KEY,
            now=1031,
        )


async def test_engine_sweeps_expired_active_plans_from_both_layers() -> None:
    engine, content_hash = _engine(_DOC)
    anchor = engine.issue_anchor(
        analysis_id=ANALYSIS_A,
        content_hash=content_hash,
        line=3,
        finding_id=FINDING,
    )
    for index in range(300):
        await engine.plan(
            analysis_id=ANALYSIS_A,
            analysis_ref=_analysis_ref(),
            principal_id=PRINCIPAL,
            candidates=[SliceCandidate(anchor_id=anchor, before_lines=0, after_lines=0)],
            idempotency_key=f"expiry-{index}",
            now=1000 + index * 2,
            ttl_seconds=1,
        )
    assert len(engine._plans) == 1
    assert len(engine._ledger._plans) == 1


async def test_engine_sweeps_terminal_cancel_replays_at_original_expiry() -> None:
    engine, content_hash = _engine(_DOC)
    anchor = engine.issue_anchor(
        analysis_id=ANALYSIS_A,
        content_hash=content_hash,
        line=3,
        finding_id=FINDING,
    )
    for index in range(100):
        plan = await engine.plan(
            analysis_id=ANALYSIS_A,
            analysis_ref=_analysis_ref(),
            principal_id=PRINCIPAL,
            candidates=[SliceCandidate(anchor_id=anchor, before_lines=0, after_lines=0)],
            idempotency_key=f"cancel-{index}",
            now=1000,
            ttl_seconds=60,
        )
        engine.cancel(
            analysis_id=ANALYSIS_A,
            analysis_ref=plan.analysis_ref,
            principal_id=PRINCIPAL,
            plan_id=plan.plan_id,
            idempotency_key=f"terminal-cancel-{index}",
            now=1000,
        )
    assert len(engine._canceled) == 100

    await engine.plan(
        analysis_id=ANALYSIS_A,
        analysis_ref=_analysis_ref(),
        principal_id=PRINCIPAL,
        candidates=[SliceCandidate(anchor_id=anchor, before_lines=0, after_lines=0)],
        idempotency_key="after-terminal-expiry",
        now=1061,
        ttl_seconds=60,
    )
    assert len(engine._canceled) == 0
    assert len(engine._plans) == 1


# --- UTF-8 / CRLF / truncation boundary safety (VAL-035, VAL-039) --------------------------------


async def test_multibyte_and_crlf_content_slices_on_clean_boundaries() -> None:
    variants = ["こんにちは alpha", "second 日本語 line", "third ✨ line ✨"]
    lines = [f"{variants[i % 3]} #{i:03d}" for i in range(60)]
    content = ("\r\n".join(lines) + "\r\n").encode("utf-8")  # CRLF, 3-byte chars, ~1.5 KiB
    engine, content_hash = _engine(content)
    anchor = engine.issue_anchor(analysis_id=ANALYSIS_A, content_hash=content_hash, line=10, finding_id=FINDING)
    view, item_id = await _plan_one(engine, anchor, before=1, after=1)
    slice_ = await engine.get_slice(
        analysis_id=ANALYSIS_A, analysis_ref=view.analysis_ref,
        principal_id=PRINCIPAL, plan_id=view.plan_id,
        item_id=item_id, replacements=(), now=1001,
    )
    starts = _line_starts(content)
    expected = content[starts[8] : starts[11]].decode("utf-8")  # lines 9..11 (line 10 +/- 1)
    assert slice_.text == expected  # byte-exact, CRLF preserved
    assert "�" not in slice_.text  # no multibyte sequence was split
    assert slice_.start_line == 9
    assert slice_.end_line == 11


async def test_oversized_single_line_is_capped_on_a_utf8_boundary() -> None:
    # One line far larger than the per-call cap, built from a 3-byte character so any mid-char
    # cut would surface as U+FFFD. The asset is sized so the hard budget exceeds the per-call cap,
    # isolating the cap (not the budget) as the reason for truncation.
    big_line = ("あ" * 30_000).encode("utf-8")  # 90_000 bytes on a single line; hard budget ~18 KiB
    content = big_line + b"\ntail\n"
    engine, content_hash = _engine(content, hard=True)
    anchor = engine.issue_anchor(analysis_id=ANALYSIS_A, content_hash=content_hash, line=1, finding_id=FINDING)
    view, item_id = await _plan_one(engine, anchor, before=0, after=0)
    assert view.items[0].byte_length <= PER_CALL_MAX_BYTES
    slice_ = await engine.get_slice(
        analysis_id=ANALYSIS_A, analysis_ref=view.analysis_ref,
        principal_id=PRINCIPAL, plan_id=view.plan_id,
        item_id=item_id, replacements=(), now=1001,
    )
    assert slice_.truncated is True
    assert slice_.byte_length <= PER_CALL_MAX_BYTES
    assert "�" not in slice_.text  # capped exactly on a character boundary
    assert set(slice_.text) == {"あ"}


async def test_overlapping_exact_cap_windows_are_partitioned_and_fetched_without_coordinate_loss() -> None:
    content = (
        b"a" * 9_999
        + b"\n"
        + b"b" * 6_383
        + b"\n"
        + b"c" * 9_999
        + b"\n"
        + b"d" * 120_000
    )
    engine, content_hash = _engine(content, hard=True)
    first_anchor = engine.issue_anchor(
        analysis_id=ANALYSIS_A,
        content_hash=content_hash,
        line=1,
        finding_id="finding-first",
    )
    second_anchor = engine.issue_anchor(
        analysis_id=ANALYSIS_A,
        content_hash=content_hash,
        line=2,
        finding_id="finding-second",
    )
    view = await engine.plan(
        analysis_id=ANALYSIS_A,
        analysis_ref=_analysis_ref(),
        principal_id=PRINCIPAL,
        candidates=[
            SliceCandidate(
                anchor_id=first_anchor,
                before_lines=0,
                after_lines=1,
                max_bytes=PER_CALL_MAX_BYTES,
            ),
            SliceCandidate(
                anchor_id=second_anchor,
                before_lines=0,
                after_lines=1,
                max_bytes=PER_CALL_MAX_BYTES,
            ),
        ],
        idempotency_key="overlap-cap",
        now=1000,
    )

    assert [(item.byte_start, item.byte_end) for item in view.items] == [
        (0, PER_CALL_MAX_BYTES),
        (PER_CALL_MAX_BYTES, 10_000 + PER_CALL_MAX_BYTES),
    ]
    assert all(item.byte_length <= PER_CALL_MAX_BYTES for item in view.items)
    slices = []
    for item in view.items:
        slices.append(
            await engine.get_slice(
                analysis_id=ANALYSIS_A,
                analysis_ref=view.analysis_ref,
                principal_id=PRINCIPAL,
                plan_id=view.plan_id,
                item_id=item.item_id,
                replacements=(),
                now=1001,
            )
        )
        assert slices[-1].disclosure_remaining_bytes == view.remaining_bytes
    assert b"".join(item.text.encode("utf-8") for item in slices) == content[:26_384]
    assert all(not item.truncated for item in slices)
    assert all(item.byte_length <= PER_CALL_MAX_BYTES for item in slices)
    assert slices[0].byte_end == slices[1].byte_start
    assert slices[-1].disclosure_committed_bytes == 26_384
    assert engine._ledger.committed_bytes(PRINCIPAL, content_hash) == 26_384


@pytest.mark.parametrize("reverse", [False, True])
async def test_engine_budget_admission_is_anchor_atomic_and_order_invariant(
    reverse: bool,
) -> None:
    content = (
        b"a" * 8_191
        + b"\n"
        + b"b" * 8_191
        + b"\n"
        + b"c" * 8_191
        + b"\n"
        + b"d" * 175_424
    )
    assert len(content) == 200_000
    engine, content_hash = _engine(content)
    first_anchor = engine.issue_anchor(
        analysis_id=ANALYSIS_A,
        content_hash=content_hash,
        line=1,
        finding_id="finding-first",
    )
    second_anchor = engine.issue_anchor(
        analysis_id=ANALYSIS_A,
        content_hash=content_hash,
        line=2,
        finding_id="finding-second",
    )
    candidates = [
        SliceCandidate(
            anchor_id=first_anchor,
            before_lines=0,
            after_lines=1,
            max_bytes=PER_CALL_MAX_BYTES,
        ),
        SliceCandidate(
            anchor_id=second_anchor,
            before_lines=0,
            after_lines=1,
            max_bytes=PER_CALL_MAX_BYTES,
        ),
    ]
    if reverse:
        candidates.reverse()
    view = await engine.plan(
        analysis_id=ANALYSIS_A,
        analysis_ref=_analysis_ref(),
        principal_id=PRINCIPAL,
        candidates=candidates,
        idempotency_key="atomic",
        now=1000,
    )

    assert [
        (item.byte_start, item.byte_end, item.anchor_refs)
        for item in view.items
    ] == [(0, PER_CALL_MAX_BYTES, (first_anchor,))]
    assert [(item.anchor_ref, item.reason) for item in view.rejected] == [
        (second_anchor, "BUDGET_EXCEEDED")
    ]
    assert {first_anchor}.isdisjoint(item.anchor_ref for item in view.rejected)


async def test_engine_rejects_duplicate_anchor_candidates_before_reservation() -> None:
    engine, content_hash = _engine(_DOC)
    anchor = engine.issue_anchor(
        analysis_id=ANALYSIS_A,
        content_hash=content_hash,
        line=3,
        finding_id=FINDING,
    )
    with pytest.raises(SourceSliceError, match="unique"):
        await engine.plan(
            analysis_id=ANALYSIS_A,
            analysis_ref=_analysis_ref(),
            principal_id=PRINCIPAL,
            candidates=[
                SliceCandidate(anchor_id=anchor, before_lines=0, after_lines=0),
                SliceCandidate(anchor_id=anchor, before_lines=1, after_lines=1),
            ],
            idempotency_key="duplicate-anchor",
            now=1000,
        )
    assert not engine._plans
    assert not engine._ledger._plans


async def test_redaction_expansion_is_utf8_byte_bounded_and_marks_the_raw_interval_partial() -> None:
    first_line = ("aa,한" * 2_730 + "aax\n").encode("utf-8")
    assert len(first_line) == PER_CALL_MAX_BYTES
    content = first_line + b"tail-padding\n" * 7_000
    engine, content_hash = _engine(content, hard=True)
    anchor = engine.issue_anchor(
        analysis_id=ANALYSIS_A,
        content_hash=content_hash,
        line=1,
        finding_id=FINDING,
    )
    view = await engine.plan(
        analysis_id=ANALYSIS_A,
        analysis_ref=_analysis_ref(),
        principal_id=PRINCIPAL,
        candidates=[
            SliceCandidate(
                anchor_id=anchor,
                before_lines=0,
                after_lines=0,
                max_bytes=PER_CALL_MAX_BYTES,
            )
        ],
        idempotency_key="redaction-expansion",
        now=1000,
    )
    assert view.items[0].byte_length == PER_CALL_MAX_BYTES

    slice_ = await engine.get_slice(
        analysis_id=ANALYSIS_A,
        analysis_ref=view.analysis_ref,
        principal_id=PRINCIPAL,
        plan_id=view.plan_id,
        item_id=view.items[0].item_id,
        replacements=(("aa", "[MASK]"),),
        now=1001,
    )

    assert len(slice_.text.encode("utf-8")) <= PER_CALL_MAX_BYTES
    assert slice_.text.endswith("...")
    assert "\ufffd" not in slice_.text
    assert "aa" not in slice_.text
    assert slice_.redacted is True
    assert slice_.truncated is True
    assert (slice_.byte_start, slice_.byte_end, slice_.byte_length) == (
        0,
        PER_CALL_MAX_BYTES,
        PER_CALL_MAX_BYTES,
    )
    assert slice_.disclosure_committed_bytes == PER_CALL_MAX_BYTES
    assert engine._ledger.committed_bytes(PRINCIPAL, content_hash) == PER_CALL_MAX_BYTES
    assert slice_.scoped_digest == engine._scoped_digest(
        engine._plans[view.plan_id],
        plan_id=view.plan_id,
        item_id=view.items[0].item_id,
        start=slice_.byte_start,
        end=slice_.byte_end,
        text=slice_.text,
    )


@pytest.mark.parametrize("reverse", [False, True])
async def test_candidate_utf8_limit_bounds_merged_post_redaction_output(
    reverse: bool,
) -> None:
    content = b"aaaa" + b"x" * 196
    engine, content_hash = _engine(content, hard=True)
    narrow_anchor = engine.issue_anchor(
        analysis_id=ANALYSIS_A,
        content_hash=content_hash,
        line=1,
        finding_id="finding-narrow",
    )
    wide_anchor = engine.issue_anchor(
        analysis_id=ANALYSIS_A,
        content_hash=content_hash,
        line=1,
        finding_id="finding-wide",
    )
    candidates = [
        SliceCandidate(
            anchor_id=narrow_anchor,
            before_lines=0,
            after_lines=0,
            max_bytes=4,
        ),
        SliceCandidate(
            anchor_id=wide_anchor,
            before_lines=0,
            after_lines=0,
            max_bytes=8,
        ),
    ]
    if reverse:
        candidates.reverse()

    view = await engine.plan(
        analysis_id=ANALYSIS_A,
        analysis_ref=_analysis_ref(),
        principal_id=PRINCIPAL,
        candidates=candidates,
        idempotency_key="merged-output-cap",
        now=1000,
    )
    assert len(view.items) == 1
    item = view.items[0]
    assert item.byte_length == 8
    assert set(item.anchor_refs) == {narrow_anchor, wide_anchor}

    first = await engine.get_slice(
        analysis_id=ANALYSIS_A,
        analysis_ref=view.analysis_ref,
        principal_id=PRINCIPAL,
        plan_id=view.plan_id,
        item_id=item.item_id,
        replacements=(("aa", "[MASK]"),),
        now=1001,
    )
    replay = await engine.get_slice(
        analysis_id=ANALYSIS_A,
        analysis_ref=view.analysis_ref,
        principal_id=PRINCIPAL,
        plan_id=view.plan_id,
        item_id=item.item_id,
        replacements=(("aa", "[MASK]"),),
        now=1002,
    )

    assert first == replay
    assert len(first.text.encode("utf-8")) <= 4
    assert first.text.endswith("...")
    assert first.truncated is True
    assert (first.byte_start, first.byte_end, first.byte_length) == (0, 8, 8)
    assert first.disclosure_committed_bytes == 8
    assert engine._ledger.committed_bytes(PRINCIPAL, content_hash) == 8


@pytest.mark.parametrize(
    "item",
    [
        {
            "item_id": "slice-a",
            "anchor_refs": ("anchor",),
            "byte_start": 0,
            "byte_end": 10,
            "byte_length": 9,
        },
        {
            "item_id": "slice-a",
            "anchor_refs": ("anchor",),
            "byte_start": 0,
            "byte_end": PER_CALL_MAX_BYTES + 1,
            "byte_length": PER_CALL_MAX_BYTES + 1,
        },
        {
            "item_id": "slice-a",
            "anchor_refs": (),
            "byte_start": 0,
            "byte_end": 10,
            "byte_length": 10,
        },
        {
            "item_id": "slice-a",
            "anchor_refs": ("anchor", "anchor"),
            "byte_start": 0,
            "byte_end": 10,
            "byte_length": 10,
        },
    ],
)
def test_disclosure_plan_item_contract_rejects_inconsistent_or_oversized_coordinates(
    item: dict[str, object],
) -> None:
    with pytest.raises(ValidationError):
        DisclosurePlanItemView.model_validate(item)


def _disclosure_plan_payload() -> dict[str, object]:
    return {
        "analysis_ref": _analysis_ref(),
        "plan_id": "disclosure-plan",
        "analysis_revision": UNBOUND_ANALYSIS_REVISION,
        "projection_revision": UNBOUND_PROJECTION_REVISION,
        "source_revision": "source-revision",
        "total_bytes": 500,
        "budget_bytes": 50,
        "committed_bytes": 20,
        # This plan-local union can overlap globally committed/reserved intervals. It therefore must
        # not participate in an invented additive budget equation.
        "reserved_bytes": 40,
        "remaining_bytes": 10,
        "items": (
            {
                "item_id": "slice-a",
                "anchor_refs": ("anchor",),
                "byte_start": 0,
                "byte_end": 40,
                "byte_length": 40,
            },
        ),
        "rejected": (),
        "expiry_epoch_seconds": 1_100,
    }


def test_disclosure_plan_contract_accepts_non_additive_plan_local_reservation() -> None:
    view = DisclosurePlanView.model_validate(_disclosure_plan_payload())

    assert view.committed_bytes + view.reserved_bytes + view.remaining_bytes > view.budget_bytes


def test_disclosure_plan_contract_accepts_exact_hard_budget_profile() -> None:
    payload = _disclosure_plan_payload()
    payload["budget_bytes"] = 100
    payload["remaining_bytes"] = 60

    view = DisclosurePlanView.model_validate(payload)

    assert view.budget_bytes == 100


@pytest.mark.parametrize(
    ("total_bytes", "budget_bytes"),
    [(0, 0), (1, 0), (4, 0), (5, 1)],
)
def test_disclosure_plan_contract_accepts_exact_zero_and_tiny_budget_profiles(
    total_bytes: int,
    budget_bytes: int,
) -> None:
    payload = _disclosure_plan_payload()
    payload.update(
        total_bytes=total_bytes,
        budget_bytes=budget_bytes,
        committed_bytes=0,
        reserved_bytes=0,
        remaining_bytes=budget_bytes,
        items=(),
        rejected=(
            {
                "anchor_ref": "anchor",
                "reason": (
                    "INVALID_SPAN"
                    if total_bytes == 0
                    else "BUDGET_EXCEEDED"
                ),
            },
        ),
    )

    view = DisclosurePlanView.model_validate(payload)

    assert view.budget_bytes == budget_bytes


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("budget_bytes", 49),
        ("budget_bytes", 51),
        ("budget_bytes", 99),
        ("budget_bytes", 500),
        ("budget_bytes", 501),
        ("committed_bytes", 51),
        ("reserved_bytes", 51),
        ("remaining_bytes", 31),
    ],
)
def test_disclosure_plan_contract_rejects_impossible_budget_facts(
    field: str,
    value: int,
) -> None:
    payload = _disclosure_plan_payload()
    payload[field] = value

    with pytest.raises(ValidationError):
        DisclosurePlanView.model_validate(payload)


def test_disclosure_plan_contract_rejects_reservation_plus_remaining_over_budget() -> None:
    payload = _disclosure_plan_payload()
    payload["remaining_bytes"] = 11

    with pytest.raises(ValidationError):
        DisclosurePlanView.model_validate(payload)


def _two_item_disclosure_plan_payload() -> dict[str, object]:
    payload = _disclosure_plan_payload()
    payload["items"] = (
        {
            "item_id": "slice-a",
            "anchor_refs": ("anchor-a",),
            "byte_start": 0,
            "byte_end": 20,
            "byte_length": 20,
        },
        {
            "item_id": "slice-b",
            "anchor_refs": ("anchor-b",),
            "byte_start": 20,
            "byte_end": 40,
            "byte_length": 20,
        },
    )
    return payload


@pytest.mark.parametrize(
    ("reserved_bytes", "committed_bytes", "remaining_bytes"),
    [(40, 0, 10), (20, 20, 10), (0, 40, 10)],
)
def test_disclosure_plan_contract_accepts_atomic_item_commit_subsets(
    reserved_bytes: int,
    committed_bytes: int,
    remaining_bytes: int,
) -> None:
    payload = _two_item_disclosure_plan_payload()
    payload.update(
        reserved_bytes=reserved_bytes,
        committed_bytes=committed_bytes,
        remaining_bytes=remaining_bytes,
    )

    view = DisclosurePlanView.model_validate(payload)

    assert view.reserved_bytes == reserved_bytes


@pytest.mark.parametrize(
    ("reserved_bytes", "committed_bytes", "remaining_bytes"),
    [
        (10, 40, 0),
        (40, 0, 20),
        (20, 5, 10),
        (0, 0, 0),
    ],
)
def test_disclosure_plan_contract_rejects_impossible_item_charge_facts(
    reserved_bytes: int,
    committed_bytes: int,
    remaining_bytes: int,
) -> None:
    payload = _two_item_disclosure_plan_payload()
    if (reserved_bytes, committed_bytes, remaining_bytes) == (0, 0, 0):
        payload["items"] = (
            *payload["items"],
            {
                "item_id": "slice-c",
                "anchor_refs": ("anchor-c",),
                "byte_start": 40,
                "byte_end": 60,
                "byte_length": 20,
            },
        )
    payload.update(
        reserved_bytes=reserved_bytes,
        committed_bytes=committed_bytes,
        remaining_bytes=remaining_bytes,
    )

    with pytest.raises(ValidationError):
        DisclosurePlanView.model_validate(payload)


def test_disclosure_plan_contract_rejects_item_past_artifact_end() -> None:
    payload = _disclosure_plan_payload()
    payload["items"] = (
        {
            "item_id": "slice-a",
            "anchor_refs": ("anchor",),
            "byte_start": 490,
            "byte_end": 501,
            "byte_length": 11,
        },
    )

    with pytest.raises(ValidationError):
        DisclosurePlanView.model_validate(payload)


@pytest.mark.parametrize(
    "reason",
    (
        "unavailable",
        r"C:\Users\Alice Smith\private\key.txt",
        "SECRET_CANARY_7f9a",
    ),
)
def test_rejected_anchor_contract_rejects_noncanonical_reason(reason: str) -> None:
    with pytest.raises(ValidationError):
        RejectedAnchorView(anchor_ref="anchor", reason=reason)


def test_source_slice_contract_rejects_utf8_text_over_the_advertised_byte_cap() -> None:
    with pytest.raises(ValidationError):
        SourceSlice(
            analysis_ref=_analysis_ref(),
            disclosure_plan_id="disclosure-plan",
            item_id="slice-item",
            anchor_ref="anchor",
            analysis_revision=UNBOUND_ANALYSIS_REVISION,
            projection_revision=UNBOUND_PROJECTION_REVISION,
            source_revision="source-revision",
            coordinate_space=COORDINATE_SPACE,
            text="한" * (PER_CALL_MAX_BYTES // 2),
            byte_start=0,
            byte_end=10,
            byte_length=10,
            start_line=1,
            end_line=1,
            scoped_digest="a" * 32,
            redacted=True,
            truncated=True,
            source_map_relation=AvailabilityState.NOT_COLLECTED,
            disclosure_committed_bytes=10,
            disclosure_remaining_bytes=0,
        )


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("disclosure_committed_bytes", 9),
        ("start_line", 2),
        ("end_line", 11),
        ("disclosure_remaining_bytes", 256 * 1024),
    ],
)
def test_source_slice_contract_rejects_impossible_charge_and_line_facts(
    field: str,
    value: int,
) -> None:
    payload: dict[str, object] = {
        "analysis_ref": _analysis_ref(),
        "disclosure_plan_id": "disclosure-plan",
        "item_id": "slice-item",
        "anchor_ref": "anchor",
        "analysis_revision": UNBOUND_ANALYSIS_REVISION,
        "projection_revision": UNBOUND_PROJECTION_REVISION,
        "source_revision": "source-revision",
        "coordinate_space": COORDINATE_SPACE,
        "text": "0123456789",
        "byte_start": 0,
        "byte_end": 10,
        "byte_length": 10,
        "start_line": 1,
        "end_line": 1,
        "scoped_digest": "a" * 32,
        "redacted": False,
        "truncated": False,
        "source_map_relation": AvailabilityState.NOT_COLLECTED,
        "disclosure_committed_bytes": 10,
        "disclosure_remaining_bytes": 256 * 1024 - 10,
    }
    payload[field] = value
    if field == "start_line":
        payload["end_line"] = value

    with pytest.raises(ValidationError):
        SourceSlice.model_validate(payload)


def test_cancel_plan_contract_rejects_charge_over_hard_budget() -> None:
    with pytest.raises(ValidationError):
        CancelPlanView(
            analysis_ref=_analysis_ref(),
            plan_id="disclosure-plan",
            released_uncommitted_bytes=128 * 1024 + 1,
            retained_committed_bytes=128 * 1024,
        )


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("anchor_ref", ""),
        ("coordinate_space", "raw_bytes"),
        ("scoped_digest", "a" * 31),
        ("scoped_digest", "g" * 32),
    ],
)
def test_source_slice_contract_rejects_invalid_identity_and_coordinate_facts(
    field: str,
    value: str,
) -> None:
    payload: dict[str, object] = {
        "analysis_ref": _analysis_ref(),
        "disclosure_plan_id": "disclosure-plan",
        "item_id": "slice-item",
        "anchor_ref": "anchor",
        "analysis_revision": UNBOUND_ANALYSIS_REVISION,
        "projection_revision": UNBOUND_PROJECTION_REVISION,
        "source_revision": "source-revision",
        "coordinate_space": COORDINATE_SPACE,
        "text": "safe",
        "byte_start": 0,
        "byte_end": 4,
        "byte_length": 4,
        "start_line": 1,
        "end_line": 1,
        "scoped_digest": "a" * 32,
        "redacted": False,
        "truncated": False,
        "source_map_relation": AvailabilityState.NOT_COLLECTED,
        "disclosure_committed_bytes": 4,
        "disclosure_remaining_bytes": 0,
    }
    payload[field] = value
    with pytest.raises(ValidationError):
        SourceSlice.model_validate(payload)


async def test_context_lines_are_clamped() -> None:
    # 40 KiB asset of 10-byte lines: a 101-line window (~1 KiB) fits both the per-call cap and the
    # default budget, so the clamp is the only thing bounding the window.
    content = ("\n".join(f"line-{i:04d}" for i in range(1, 4001)) + "\n").encode("utf-8")
    engine, content_hash = _engine(content)
    anchor = engine.issue_anchor(analysis_id=ANALYSIS_A, content_hash=content_hash, line=2000, finding_id=FINDING)
    view, item_id = await _plan_one(engine, anchor, before=10_000, after=10_000)
    slice_ = await engine.get_slice(
        analysis_id=ANALYSIS_A, analysis_ref=view.analysis_ref,
        principal_id=PRINCIPAL, plan_id=view.plan_id,
        item_id=item_id, replacements=(), now=1001,
    )
    # before/after clamp to MAX_CONTEXT_LINES: exactly lines 1950..2050.
    assert slice_.start_line == 2000 - MAX_CONTEXT_LINES
    assert slice_.end_line == 2000 + MAX_CONTEXT_LINES
    assert slice_.truncated is False


# --- end-to-end reconstruction resistance (VAL-037) ---------------------------------------------


async def test_cumulative_budget_holds_across_many_slices() -> None:
    content = ("\n".join(f"row {i:04d} content padding here" for i in range(1, 401)) + "\n").encode("utf-8")
    engine, content_hash = _engine(content)
    budget = disclosure_budget(len(content))
    assert 0 < budget < len(content)

    now = 1000
    for line in range(1, 401, 3):
        anchor = engine.issue_anchor(
            analysis_id=ANALYSIS_A, content_hash=content_hash, line=line, finding_id=FINDING
        )
        view = await engine.plan(
            analysis_id=ANALYSIS_A,
            analysis_ref=_analysis_ref(),
            principal_id=PRINCIPAL,
            candidates=[SliceCandidate(anchor_id=anchor, before_lines=2, after_lines=2)],
            idempotency_key=f"round-{line}",
            now=now,
        )
        for item in view.items:
            await engine.get_slice(
                analysis_id=ANALYSIS_A, analysis_ref=view.analysis_ref,
                principal_id=PRINCIPAL, plan_id=view.plan_id,
                item_id=item.item_id, replacements=(), now=now + 1,
            )
        now += 100
        committed = engine._ledger.committed_bytes(PRINCIPAL, content_hash)
        assert committed <= budget < len(content)

    # Once the budget is spent, further windows are rejected, never served.
    assert engine._ledger.committed_bytes(PRINCIPAL, content_hash) <= budget


async def test_budget_is_shared_across_analyses_of_the_same_asset() -> None:
    engine, content_hash = _engine(_DOC)
    anchor_a = engine.issue_anchor(analysis_id=ANALYSIS_A, content_hash=content_hash, line=3, finding_id=FINDING)
    view_a, item_a = await _plan_one(engine, anchor_a, before=1, after=1)
    await engine.get_slice(
        analysis_id=ANALYSIS_A, analysis_ref=view_a.analysis_ref,
        principal_id=PRINCIPAL, plan_id=view_a.plan_id,
        item_id=item_a, replacements=(), now=1001,
    )
    committed = engine._ledger.committed_bytes(PRINCIPAL, content_hash)

    # A different analysis of the SAME content sees the already-spent budget (no reset, VAL-037).
    anchor_b = engine.issue_anchor(analysis_id=ANALYSIS_B, content_hash=content_hash, line=6, finding_id=FINDING)
    view_b = await engine.plan(
        analysis_id=ANALYSIS_B,
        analysis_ref=_analysis_ref(ANALYSIS_B),
        principal_id=PRINCIPAL,
        candidates=[SliceCandidate(anchor_id=anchor_b, before_lines=1, after_lines=1)],
        idempotency_key="b",
        now=2000,
    )
    assert view_b.plan_id != view_a.plan_id
    assert view_b.committed_bytes == committed
    assert view_b.remaining_bytes <= disclosure_budget(len(_DOC)) - committed
