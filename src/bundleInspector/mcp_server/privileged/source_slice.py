"""SourceSliceEngine — server-mediated, budget-bounded source disclosure (sub-increment 2e-ii).

Wires the certified :class:`SourceDisclosureLedger` (unique-byte budget, doc 09 MCP-AI-013) to the
immutable artifact bytes so an AI can read *bounded, credential-redacted* windows of an analyzed asset
without ever reconstructing it (doc 11 VAL-035/037/038/039). Every trust boundary is enforced here:

* **No caller-chosen offsets.** The AI never names a byte range. It presents a *server-issued, opaque
  AEAD anchor* (minted from a real finding and bound to one grant, analysis, content family, line,
  opaque finding, and optional opaque asset subject). The engine
  resolves the anchor to a line, then to a *line-aligned* byte span with clamped context — so a caller can
  only ever ask "around this finding," never "bytes 0..N" (VAL-038).
* **Cross-analysis anchors are rejected.** An anchor minted under analysis A never resolves under analysis
  B; the plan's idempotency is analysis-scoped so plan ids never alias across analyses.
* **Cumulative unique-byte budget.** All spans go through the ledger keyed by ``(principal, content
  family)``; the committed charge never resets, so no sequence of plans/slices can stitch the asset back
  together (VAL-037). The content family is the immutable content hash, shared across analyses of the same
  asset, so re-analysis/aliasing cannot re-open the budget. When the ledger is backed by a
  :class:`~bundleInspector.mcp_server.privileged.disclosure_journal.DisclosureJournal` (as the served
  server wires it) the committed charge is persisted to a sealed, crash-safe snapshot, so a process
  restart cannot reset it either.
* **Credentials never cross.** The slice bytes pass through the exact fail-closed
  :func:`redact_source_slice_bytes` before being placed in the DTO (VAL-039); spans are cut only on
  UTF-8 character boundaries so a multibyte sequence is never split, and any detected secret overlapping
  the span — a prefix/suffix at the cut or a strict interior fragment of a multi-line secret — is masked
  at the byte level so no raw credential bytes survive at any position.

The engine is thick-Python and provider-agnostic: it reads bytes through an :class:`ArtifactProvider`
protocol (the concrete adapter over :class:`ArtifactStore` is wired in the server layer). The commit
happens *before* the slice text is built, so a durable audit/commit precedes disclosure.
"""

from __future__ import annotations

import base64
import binascii
import bisect
import hashlib
import hmac
import os
import re
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass, field
from typing import Literal, Protocol, runtime_checkable

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from bundleInspector.core.source_limits import (
    NORMALIZED_SOURCE_LINES_MAX,
    SOURCE_ARTIFACT_PLAINTEXT_BYTES_MAX,
    SOURCE_DISCLOSURE_CANDIDATES_MAX,
)
from bundleInspector.mcp_server.contract.analysis import AnalysisRef, EvidenceRef
from bundleInspector.mcp_server.contract.canonical import (
    CanonicalizationError,
    canonical_json_bytes,
    parse_strict_json,
)
from bundleInspector.mcp_server.contract.envelopes import AvailabilityState
from bundleInspector.mcp_server.contract.source import (
    CancelPlanView,
    DisclosurePlanItemView,
    DisclosurePlanView,
    RejectedAnchorView,
    SourceSlice,
)
from bundleInspector.mcp_server.privileged.disclosure import (
    DEFAULT_PLAN_TTL_SECONDS,
    PER_CALL_MAX_BYTES,
    CancelResult,
    DisclosureError,
    DisclosurePlanResult,
    SourceDisclosureLedger,
)
from bundleInspector.mcp_server.privileged.redact import redact_source_slice_bytes_result
from bundleInspector.reporter.public_view import _SecretReplacements
from bundleInspector.storage.normalized_source import (
    NormalizedSourceLineIndexError,
    normalized_utf8_line_starts,
)

__all__ = [
    "COORDINATE_SPACE",
    "MAX_CANDIDATES",
    "MAX_CONTEXT_LINES",
    "ArtifactProvider",
    "SliceCandidate",
    "SourceSliceEngine",
    "SourceSliceError",
]

_ANCHOR_VERSION = 4
_ANCHOR_MAGIC = b"BISA4"
_ANCHOR_AAD = b"bundleinspector.source-anchor.v4\0" + _ANCHOR_MAGIC
_ANCHOR_NONCE_BYTES = 12
_ANCHOR_TAG_BYTES = 16
_MAX_ANCHOR_PLAINTEXT_BYTES = 2048
_MAX_ANCHOR_PACKED_BYTES = 3072
_ANCHOR_KEY_DOMAIN = b"bundleinspector.source-anchor.aead-key.v4\0"
_SOURCE_REVISION_KEY_DOMAIN = b"bundleinspector.source-revision.hmac-key.v2\0"
_SCOPED_DIGEST_KEY_DOMAIN = b"bundleinspector.source-slice.digest-key.v3\0"
_SCOPED_DIGEST_MESSAGE_DOMAIN = b"bundleinspector.source-slice.digest.v3\0"
_CANCEL_IDEMPOTENCY_KEY_DOMAIN = b"bundleinspector.source-cancel.idempotency-key.v1\0"
_CANCEL_IDEMPOTENCY_MESSAGE_DOMAIN = b"bundleinspector.source-cancel.idempotency.v1\0"
_PURPOSE_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]*$")
_IDEMPOTENCY_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]*$")
_EVIDENCE_TOKEN_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,159}$")
_CONTENT_HASH_PATTERN = re.compile(r"^[0-9a-f]{64}$")
COORDINATE_SPACE: Literal["normalized_utf8"] = "normalized_utf8"
MAX_CONTEXT_LINES = 50
MAX_CANDIDATES = SOURCE_DISCLOSURE_CANDIDATES_MAX
_MAX_ANCHOR_LENGTH = 4096
_MAX_IDEMPOTENCY_KEY_LENGTH = 128
_MAX_SOURCE_LINES = NORMALIZED_SOURCE_LINES_MAX
_MAX_SOURCE_ARTIFACT_BYTES = SOURCE_ARTIFACT_PLAINTEXT_BYTES_MAX
_UNBOUND_ANALYSIS_REVISION = "unbound-analysis-revision"
_UNBOUND_PROJECTION_REVISION = "unbound-projection-revision"


class SourceSliceError(ValueError):
    """Whole-call failure for an invalid anchor, unknown/expired plan, or unretrievable artifact.

    The service maps this to the single indistinguishable ``PassiveResourceUnavailable`` so a caller
    cannot probe which anchor/plan/artifact existed (doc 09 MCP-AI-004/021/026).
    """


def _verified_source_bytes(
    value: object,
    *,
    content_hash: str,
    expected_size: int | None = None,
) -> bytes:
    """Return exact immutable bytes only when their size and content address still match."""

    if type(value) is not bytes:
        raise SourceSliceError("source artifact is unavailable")
    if expected_size is not None and len(value) != expected_size:
        raise SourceSliceError("source artifact no longer matches the disclosure plan")
    if (
        _CONTENT_HASH_PATTERN.fullmatch(content_hash) is None
        or not hmac.compare_digest(hashlib.sha256(value).hexdigest(), content_hash)
    ):
        raise SourceSliceError("source artifact content identity does not match")
    return value


def _validate_grant_identity(value: object, *, label: str) -> str:
    if not isinstance(value, str) or not value:
        raise ValueError(f"source-slice {label} must be a non-empty string")
    try:
        encoded = value.encode("utf-8")
    except UnicodeError as exc:
        raise ValueError(f"source-slice {label} must be valid UTF-8") from exc
    if len(encoded) > 512:
        raise ValueError(f"source-slice {label} exceeds 512 UTF-8 bytes")
    return value


class ArtifactProvider(Protocol):
    """Returns the immutable normalized (beautified) bytes for a content hash, or ``None`` if absent.

    The concrete adapter resolves ``content_hash`` through the sealed content-addressed store; the engine
    treats it as an opaque, immutable content-family identity whose length is the disclosure denominator.
    """

    async def get_source_bytes(self, content_hash: str) -> bytes | None: ...


@runtime_checkable
class ExactJobArtifactProvider(Protocol):
    """Reads one authenticated artifact identity from exactly one existing job."""

    async def get_source_bytes_for_job(
        self,
        raw_key: str,
        content_hash: str,
        expected_size: int,
    ) -> bytes | None: ...


PostProviderGuard = Callable[[], Awaitable[int | None]]


@dataclass(frozen=True)
class SliceCandidate:
    """One requested window: a server-issued anchor plus clamped line context and a byte cap."""

    anchor_id: str
    before_lines: int = 3
    after_lines: int = 3
    max_bytes: int = PER_CALL_MAX_BYTES
    purpose_code: str | None = None


@dataclass(frozen=True)
class _ResolvedAnchor:
    anchor_id: str
    analysis_revision: str
    projection_revision: str
    source_revision: str
    content_hash: str
    artifact_job: str | None
    artifact_size: int | None
    line: int
    finding_id: str
    asset_ref: str | None
    before_lines: int
    after_lines: int
    max_bytes: int
    purpose_code: str | None


@dataclass
class _EnginePlan:
    analysis_ref: AnalysisRef
    analysis_id: str
    analysis_revision: str
    projection_revision: str
    source_revision: str
    principal_id: str
    content_hash: str
    total_bytes: int
    expiry: int
    artifact_job: str | None = field(default=None, compare=False)
    artifact_size: int | None = field(default=None, compare=False)
    anchor_refs_by_item: dict[str, tuple[str, ...]] = field(default_factory=dict)
    finding_refs_by_item: dict[str, tuple[str, ...]] = field(default_factory=dict)
    asset_refs_by_item: dict[str, tuple[str | None, ...]] = field(default_factory=dict)
    interval_by_item: dict[str, tuple[int, int]] = field(default_factory=dict)
    output_limit_by_item: dict[str, int] = field(default_factory=dict)
    truncated_items: set[str] = field(default_factory=set)


@dataclass(frozen=True)
class _CanceledEnginePlan:
    analysis_id: str
    analysis_revision: str
    projection_revision: str
    source_revision: str
    principal_id: str
    expiry: int
    cancel_idempotency_digest: bytes
    view: CancelPlanView


class _ByteLineIndex:
    """Strict normalized-UTF-8 byte/line index using ECMAScript line terminators."""

    __slots__ = ("_data", "_starts")

    def __init__(self, data: bytes) -> None:
        try:
            starts = normalized_utf8_line_starts(data)
        except NormalizedSourceLineIndexError as exc:
            raise SourceSliceError("source artifact has invalid normalized UTF-8 coordinates") from exc
        self._data = data
        self._starts = starts

    def span_for_lines(self, center: int, before: int, after: int) -> tuple[int, int] | None:
        """Line-aligned byte span [start, end) around ``center`` (1-indexed), or ``None`` if OOR."""
        n = len(self._starts)
        if center < 1 or center > n:
            return None
        first = max(1, center - before)
        last = min(n, center + after)
        start = self._starts[first - 1]
        end = self._starts[last] if last < n else len(self._data)
        return (start, end)

    def line_at(self, offset: int) -> int:
        """1-indexed line containing ``offset`` (offsets in [0, len]) ."""
        return max(1, bisect.bisect_right(self._starts, offset))

    def cap_span(self, start: int, end: int, max_bytes: int) -> tuple[int, int, bool]:
        """Cap [start, end) to <= ``max_bytes``, preferring a line boundary then a UTF-8 boundary."""
        limit = max(1, min(max_bytes, PER_CALL_MAX_BYTES))
        if end - start <= limit:
            return start, end, False
        hard = start + limit
        line_boundary_index = bisect.bisect_right(self._starts, hard) - 1
        line_boundary = self._starts[line_boundary_index]
        if line_boundary > start:
            return start, line_boundary, True
        boundary = hard
        while boundary > start and (self._data[boundary] & 0xC0) == 0x80:
            boundary -= 1
        return start, boundary, True


class SourceSliceEngine:
    """Issues anchors and serves budget-bounded, redacted source slices for one passive grant."""

    def __init__(
        self,
        *,
        signing_key: bytes,
        principal_id: str,
        policy_revision: str,
        provider: ArtifactProvider,
        ledger: SourceDisclosureLedger,
    ) -> None:
        if len(signing_key) < 32:
            raise ValueError("source-slice signing key must be at least 32 bytes")
        self._principal_id = _validate_grant_identity(
            principal_id,
            label="principal identity",
        )
        self._policy_revision = _validate_grant_identity(
            policy_revision,
            label="policy revision",
        )
        self._anchor_aead = AESGCM(
            hmac.new(signing_key, _ANCHOR_KEY_DOMAIN, hashlib.sha256).digest()
        )
        self._source_revision_key = hmac.new(
            signing_key,
            _SOURCE_REVISION_KEY_DOMAIN,
            hashlib.sha256,
        ).digest()
        self._scoped_digest_key = hmac.new(
            signing_key,
            _SCOPED_DIGEST_KEY_DOMAIN,
            hashlib.sha256,
        ).digest()
        self._cancel_idempotency_key = hmac.new(
            signing_key,
            _CANCEL_IDEMPOTENCY_KEY_DOMAIN,
            hashlib.sha256,
        ).digest()
        self._provider = provider
        self._ledger = ledger
        self._plans: dict[str, _EnginePlan] = {}
        self._canceled: dict[str, _CanceledEnginePlan] = {}

    def is_bound_to_grant(self, *, principal_id: str, policy_revision: str) -> bool:
        """Return whether this engine was provisioned for the exact protected grant."""

        if not isinstance(principal_id, str) or not isinstance(policy_revision, str):
            return False
        try:
            return _same_text(self._principal_id, principal_id) and _same_text(
                self._policy_revision,
                policy_revision,
            )
        except UnicodeError:
            return False

    def _require_principal(self, principal_id: object) -> None:
        if not isinstance(principal_id, str):
            raise SourceSliceError("source disclosure principal does not match the engine grant")
        try:
            matches = _same_text(self._principal_id, principal_id)
        except UnicodeError as exc:
            raise SourceSliceError(
                "source disclosure principal does not match the engine grant"
            ) from exc
        if not matches:
            raise SourceSliceError("source disclosure principal does not match the engine grant")

    def _sweep(self, now: int) -> None:
        for plan_id in sorted(
            plan_id
            for plan_id, plan in self._plans.items()
            if plan.expiry <= now
        ):
            del self._plans[plan_id]
        for plan_id in sorted(
            plan_id
            for plan_id, plan in self._canceled.items()
            if plan.expiry <= now
        ):
            del self._canceled[plan_id]

    # -- server-issued anchors -----------------------------------------------------------------

    def source_revision(
        self,
        content_hash: str,
        *,
        artifact_job: str | None = None,
        artifact_size: int | None = None,
    ) -> str:
        if not content_hash:
            raise SourceSliceError("source revision requires a content identity")
        if (artifact_job is None) != (artifact_size is None):
            raise SourceSliceError("source revision artifact scope is incomplete")
        material = content_hash.encode("utf-8")
        if artifact_job is not None:
            if (
                not artifact_job
                or len(artifact_job.encode("utf-8")) > 512
                or isinstance(artifact_size, bool)
                or not isinstance(artifact_size, int)
                or not 0 <= artifact_size <= _MAX_SOURCE_ARTIFACT_BYTES
                or _CONTENT_HASH_PATTERN.fullmatch(content_hash) is None
            ):
                raise SourceSliceError("source revision artifact scope is invalid")
            material = canonical_json_bytes(
                {
                    "artifact_job": artifact_job,
                    "artifact_size": artifact_size,
                    "content_hash": content_hash,
                }
            )
        digest = hmac.new(
            self._source_revision_key,
            b"source-revision.v2\0" + material,
            hashlib.sha256,
        ).hexdigest()[:32]
        return f"source-{digest}"

    def issue_anchor(
        self,
        *,
        analysis_id: str,
        content_hash: str,
        line: int,
        finding_id: str,
        asset_ref: str | None = None,
        artifact_job: str | None = None,
        artifact_size: int | None = None,
        analysis_revision: str = _UNBOUND_ANALYSIS_REVISION,
        projection_revision: str = _UNBOUND_PROJECTION_REVISION,
    ) -> str:
        """Mint an opaque AEAD anchor for one grant, analysis, source, and evidence subject."""
        evidence_tokens = (
            analysis_id,
            analysis_revision,
            projection_revision,
            finding_id,
        )
        if any(
            not isinstance(value, str)
            or _EVIDENCE_TOKEN_PATTERN.fullmatch(value) is None
            for value in evidence_tokens
        ) or (
            asset_ref is not None
            and (
                not isinstance(asset_ref, str)
                or _EVIDENCE_TOKEN_PATTERN.fullmatch(asset_ref) is None
            )
        ):
            raise SourceSliceError("anchor evidence identity is invalid")
        identities = (
            analysis_id,
            analysis_revision,
            projection_revision,
            self._principal_id,
            self._policy_revision,
            content_hash,
            finding_id,
        )
        if any(
            not isinstance(value, str)
            or not value
            or len(value.encode("utf-8")) > 512
            for value in identities
        ):
            raise SourceSliceError("anchor requires analysis, content, and finding identity")
        if isinstance(line, bool) or not isinstance(line, int) or line < 1:
            raise SourceSliceError("anchor line must be a positive integer")
        if line > _MAX_SOURCE_LINES:
            raise SourceSliceError("anchor line exceeds the supported line count")
        if (artifact_job is None) != (artifact_size is None):
            raise SourceSliceError("anchor artifact scope is incomplete")
        if artifact_job is not None:
            if (
                not artifact_job
                or len(artifact_job.encode("utf-8")) > 512
                or isinstance(artifact_size, bool)
                or not isinstance(artifact_size, int)
                or not 0 <= artifact_size <= _MAX_SOURCE_ARTIFACT_BYTES
                or _CONTENT_HASH_PATTERN.fullmatch(content_hash) is None
            ):
                raise SourceSliceError("anchor artifact scope is invalid")
        payload = canonical_json_bytes(
            {
                "v": _ANCHOR_VERSION,
                "analysis_id": analysis_id,
                "analysis_revision": analysis_revision,
                "projection_revision": projection_revision,
                "principal_id": self._principal_id,
                "policy_revision": self._policy_revision,
                "source_revision": self.source_revision(
                    content_hash,
                    artifact_job=artifact_job,
                    artifact_size=artifact_size,
                ),
                "content_hash": content_hash,
                "artifact_job": artifact_job,
                "artifact_size": artifact_size,
                "line": line,
                "finding_id": finding_id,
                "asset_ref": asset_ref,
            }
        )
        if len(payload) > _MAX_ANCHOR_PLAINTEXT_BYTES:
            raise SourceSliceError("anchor payload is too large")
        try:
            nonce = os.urandom(_ANCHOR_NONCE_BYTES)
        except OSError as exc:
            raise SourceSliceError("anchor nonce generation failed") from exc
        if len(nonce) != _ANCHOR_NONCE_BYTES:
            raise SourceSliceError("anchor nonce generation failed")
        packed = (
            _ANCHOR_MAGIC
            + nonce
            + self._anchor_aead.encrypt(nonce, payload, _ANCHOR_AAD)
        )
        token = base64.urlsafe_b64encode(packed).rstrip(b"=").decode("ascii")
        if len(token) > _MAX_ANCHOR_LENGTH:
            raise SourceSliceError("anchor token is too large")
        return token

    def _decode_anchor(
        self,
        anchor_id: str,
        *,
        analysis_id: str,
    ) -> tuple[
        str,
        str,
        str,
        str,
        str | None,
        int | None,
        int,
        str,
        str | None,
    ]:
        if not isinstance(anchor_id, str) or not 1 <= len(anchor_id) <= _MAX_ANCHOR_LENGTH:
            raise SourceSliceError("anchor is malformed")
        try:
            padded = anchor_id + "=" * (-len(anchor_id) % 4)
            packed = base64.urlsafe_b64decode(padded.encode("ascii"))
            canonical = base64.urlsafe_b64encode(packed).rstrip(b"=").decode("ascii")
            if not hmac.compare_digest(anchor_id, canonical):
                raise SourceSliceError("anchor encoding is not canonical")
            minimum = len(_ANCHOR_MAGIC) + _ANCHOR_NONCE_BYTES + _ANCHOR_TAG_BYTES
            if (
                not minimum <= len(packed) <= _MAX_ANCHOR_PACKED_BYTES
                or not packed.startswith(_ANCHOR_MAGIC)
            ):
                raise SourceSliceError("anchor envelope is invalid")
            nonce_start = len(_ANCHOR_MAGIC)
            nonce = packed[nonce_start : nonce_start + _ANCHOR_NONCE_BYTES]
            ciphertext = packed[nonce_start + _ANCHOR_NONCE_BYTES :]
            payload = self._anchor_aead.decrypt(nonce, ciphertext, _ANCHOR_AAD)
            if len(payload) > _MAX_ANCHOR_PLAINTEXT_BYTES:
                raise SourceSliceError("anchor payload is too large")
            state = parse_strict_json(payload)
            if canonical_json_bytes(state) != payload:
                raise SourceSliceError("anchor payload is not canonical")
        except (
            binascii.Error,
            UnicodeError,
            ValueError,
            InvalidTag,
            CanonicalizationError,
        ) as exc:
            if isinstance(exc, SourceSliceError):
                raise
            raise SourceSliceError("anchor is malformed") from exc
        required_fields = {
            "v",
            "analysis_id",
            "analysis_revision",
            "projection_revision",
            "principal_id",
            "policy_revision",
            "source_revision",
            "content_hash",
            "artifact_job",
            "artifact_size",
            "line",
            "finding_id",
            "asset_ref",
        }
        if (
            not isinstance(state, dict)
            or set(state) != required_fields
            or state.get("v") != _ANCHOR_VERSION
        ):
            raise SourceSliceError("anchor payload is invalid")
        bound_analysis = state.get("analysis_id")
        bound_principal = state.get("principal_id")
        bound_policy = state.get("policy_revision")
        if (
            not isinstance(bound_analysis, str)
            or not _same_text(bound_analysis, analysis_id)
            or not isinstance(bound_principal, str)
            or not _same_text(bound_principal, self._principal_id)
            or not isinstance(bound_policy, str)
            or not _same_text(bound_policy, self._policy_revision)
        ):
            raise SourceSliceError("anchor is not bound to this analysis")
        content_hash = state.get("content_hash")
        analysis_revision = state.get("analysis_revision")
        projection_revision = state.get("projection_revision")
        source_revision = state.get("source_revision")
        artifact_job = state.get("artifact_job")
        artifact_size = state.get("artifact_size")
        line = state.get("line")
        finding_id = state.get("finding_id")
        asset_ref = state.get("asset_ref")
        if (
            not isinstance(content_hash, str)
            or not content_hash
            or not isinstance(analysis_revision, str)
            or _EVIDENCE_TOKEN_PATTERN.fullmatch(analysis_revision) is None
            or not isinstance(projection_revision, str)
            or _EVIDENCE_TOKEN_PATTERN.fullmatch(projection_revision) is None
            or not isinstance(source_revision, str)
            or not source_revision
            or (artifact_job is None) != (artifact_size is None)
            or (
                artifact_job is not None
                and (
                    not isinstance(artifact_job, str)
                    or not artifact_job
                    or len(artifact_job.encode("utf-8")) > 512
                    or isinstance(artifact_size, bool)
                    or not isinstance(artifact_size, int)
                    or not 0 <= artifact_size <= _MAX_SOURCE_ARTIFACT_BYTES
                    or _CONTENT_HASH_PATTERN.fullmatch(content_hash) is None
                )
            )
            or isinstance(line, bool)
            or not isinstance(line, int)
            or not 1 <= line <= _MAX_SOURCE_LINES
            or not isinstance(finding_id, str)
            or _EVIDENCE_TOKEN_PATTERN.fullmatch(finding_id) is None
            or (
                asset_ref is not None
                and (
                    not isinstance(asset_ref, str)
                    or _EVIDENCE_TOKEN_PATTERN.fullmatch(asset_ref) is None
                )
            )
        ):
            raise SourceSliceError("anchor payload is invalid")
        if not _same_text(
            source_revision,
            self.source_revision(
                content_hash,
                artifact_job=artifact_job,
                artifact_size=artifact_size,
            ),
        ):
            raise SourceSliceError("anchor source revision is invalid")
        return (
            analysis_revision,
            projection_revision,
            source_revision,
            content_hash,
            artifact_job,
            artifact_size,
            line,
            finding_id,
            asset_ref,
        )

    def _resolve_candidate(
        self,
        candidate: SliceCandidate,
        *,
        analysis_id: str,
    ) -> _ResolvedAnchor:
        (
            analysis_revision,
            projection_revision,
            source_revision,
            content_hash,
            artifact_job,
            artifact_size,
            line,
            finding_id,
            asset_ref,
        ) = self._decode_anchor(
            candidate.anchor_id,
            analysis_id=analysis_id,
        )
        before = _clamp(candidate.before_lines, 0, MAX_CONTEXT_LINES)
        after = _clamp(candidate.after_lines, 0, MAX_CONTEXT_LINES)
        max_bytes = _clamp(candidate.max_bytes, 1, PER_CALL_MAX_BYTES)
        purpose_code = _normalize_purpose(candidate.purpose_code)
        return _ResolvedAnchor(
            anchor_id=candidate.anchor_id,
            analysis_revision=analysis_revision,
            projection_revision=projection_revision,
            source_revision=source_revision,
            content_hash=content_hash,
            artifact_job=artifact_job,
            artifact_size=artifact_size,
            line=line,
            finding_id=finding_id,
            asset_ref=asset_ref,
            before_lines=before,
            after_lines=after,
            max_bytes=max_bytes,
            purpose_code=purpose_code,
        )

    # -- plan ----------------------------------------------------------------------------------

    async def _load_source_bytes(
        self,
        *,
        content_hash: str,
        artifact_job: str | None,
        artifact_size: int | None,
        expected_size: int | None = None,
    ) -> bytes:
        if artifact_job is None:
            value = await self._provider.get_source_bytes(content_hash)
        else:
            if (
                artifact_size is None
                or not isinstance(self._provider, ExactJobArtifactProvider)
            ):
                raise SourceSliceError("exact-job source provider is unavailable")
            value = await self._provider.get_source_bytes_for_job(
                artifact_job,
                content_hash,
                artifact_size,
            )
        return _verified_source_bytes(
            value,
            content_hash=content_hash,
            expected_size=(
                expected_size
                if expected_size is not None
                else artifact_size
            ),
        )

    @staticmethod
    async def _post_provider_now(
        guard: PostProviderGuard | None,
        initial_now: int,
    ) -> int:
        if guard is None:
            return initial_now
        fresh_now = await guard()
        if (
            isinstance(fresh_now, bool)
            or not isinstance(fresh_now, int)
            or fresh_now < initial_now
        ):
            raise SourceSliceError("source disclosure state changed during artifact access")
        return fresh_now

    async def plan(
        self,
        *,
        analysis_id: str,
        analysis_ref: AnalysisRef,
        principal_id: str,
        candidates: list[SliceCandidate],
        idempotency_key: str,
        now: int,
        analysis_revision: str | None = None,
        projection_revision: str | None = None,
        ttl_seconds: int = DEFAULT_PLAN_TTL_SECONDS,
        post_provider_guard: PostProviderGuard | None = None,
        require_artifact_scope: bool = False,
    ) -> DisclosurePlanView:
        if not 1 <= len(candidates) <= MAX_CANDIDATES:
            raise SourceSliceError("a plan must have 1-20 candidates")
        self._sweep(now)
        self._require_principal(principal_id)
        if not hmac.compare_digest(analysis_ref.analysis_id, analysis_id):
            raise SourceSliceError("analysis_ref does not match analysis_id")
        resolved = sorted(
            (
                self._resolve_candidate(
                    candidate,
                    analysis_id=analysis_id,
                )
                for candidate in candidates
            ),
            key=lambda item: (
                item.anchor_id,
                item.before_lines,
                item.after_lines,
                item.max_bytes,
                item.purpose_code or "",
            ),
        )
        if len({item.anchor_id for item in resolved}) != len(resolved):
            raise SourceSliceError("source disclosure candidates must use unique anchors")
        request_context = hashlib.sha256(
            canonical_json_bytes(
                [
                    {
                        "anchor_id": item.anchor_id,
                        "before_lines": item.before_lines,
                        "after_lines": item.after_lines,
                        "max_bytes": item.max_bytes,
                        "purpose_code": item.purpose_code,
                    }
                    for item in resolved
                ]
            )
        ).hexdigest()
        bound_analysis_revision = analysis_ref.analysis_revision
        bound_projection_revision = analysis_ref.projection_revision
        if (
            analysis_revision is not None
            and not hmac.compare_digest(analysis_revision, bound_analysis_revision)
        ) or (
            projection_revision is not None
            and not hmac.compare_digest(
                projection_revision,
                bound_projection_revision,
            )
        ):
            raise SourceSliceError("analysis_ref does not match supplied revisions")
        source_revision = resolved[0].source_revision
        content_hash = resolved[0].content_hash
        artifact_job = resolved[0].artifact_job
        artifact_size = resolved[0].artifact_size
        if require_artifact_scope and (
            artifact_job is None or artifact_size is None
        ):
            raise SourceSliceError("source anchor lacks exact-job artifact scope")
        if any(not hmac.compare_digest(item.content_hash, content_hash) for item in resolved):
            raise SourceSliceError("all anchors in a plan must target one content family")
        if any(
            not hmac.compare_digest(item.analysis_revision, bound_analysis_revision)
            or not hmac.compare_digest(item.projection_revision, bound_projection_revision)
            or not hmac.compare_digest(item.source_revision, source_revision)
            or item.artifact_job != artifact_job
            or item.artifact_size != artifact_size
            for item in resolved
        ):
            raise SourceSliceError("all anchors must match the current analysis and source revision")

        data = await self._load_source_bytes(
            content_hash=content_hash,
            artifact_job=artifact_job,
            artifact_size=artifact_size,
        )
        index = _ByteLineIndex(data)

        clean: list[tuple[str, int, int]] = []
        soft_rejected: list[RejectedAnchorView] = []
        truncated_anchors: set[str] = set()
        for item in resolved:
            raw_span = index.span_for_lines(item.line, item.before_lines, item.after_lines)
            if raw_span is None:
                soft_rejected.append(RejectedAnchorView(anchor_ref=item.anchor_id, reason="INVALID_SPAN"))
                continue
            start, end, was_capped = index.cap_span(raw_span[0], raw_span[1], item.max_bytes)
            if start >= end:
                soft_rejected.append(RejectedAnchorView(anchor_ref=item.anchor_id, reason="INVALID_SPAN"))
                continue
            if was_capped:
                truncated_anchors.add(item.anchor_id)
            clean.append((item.anchor_id, start, end))

        if not clean:
            raise SourceSliceError("no anchor resolved to a non-empty span")
        mutation_now = await self._post_provider_now(
            post_provider_guard,
            now,
        )

        try:
            result, publication_guard = self._ledger.plan_for_publication(
                principal_id=principal_id,
                content_family=content_hash,
                total_bytes=len(data),
                candidates=clean,
                idempotency_key=(
                    f"{analysis_id}\0{bound_analysis_revision}\0{bound_projection_revision}"
                    f"\0{source_revision}\0{idempotency_key}"
                ),
                now=mutation_now,
                ttl_seconds=ttl_seconds,
                request_context=request_context,
            )
        except DisclosureError as exc:
            # e.g. too many outstanding plans -> collapse to the one indistinguishable failure the
            # service maps to PassiveResourceUnavailable, matching get_slice/cancel (VAL-004/021/026).
            raise SourceSliceError("disclosure plan could not be reserved") from exc
        engine_plan_preexisted = result.plan_id in self._plans
        try:
            self._remember_plan(
                result,
                analysis_ref=analysis_ref,
                analysis_id=analysis_id,
                analysis_revision=bound_analysis_revision,
                projection_revision=bound_projection_revision,
                source_revision=source_revision,
                principal_id=principal_id,
                content_hash=content_hash,
                output_limit_by_anchor={
                    item.anchor_id: item.max_bytes
                    for item in resolved
                },
                finding_ref_by_anchor={
                    item.anchor_id: item.finding_id
                    for item in resolved
                },
                asset_ref_by_anchor={
                    item.anchor_id: item.asset_ref
                    for item in resolved
                },
                truncated_anchors=truncated_anchors,
            )
            self._remember_plan_artifact_scope(
                result.plan_id,
                artifact_job=artifact_job,
                artifact_size=artifact_size,
            )
            view = _to_plan_view(
                result,
                soft_rejected,
                analysis_ref=analysis_ref,
                analysis_revision=bound_analysis_revision,
                projection_revision=bound_projection_revision,
                source_revision=source_revision,
            )
            if publication_guard is not None:
                self._ledger.mark_plan_published(publication_guard)
        except Exception:
            if publication_guard is not None:
                try:
                    self._ledger.discard_unpublished_plan(publication_guard)
                except DisclosureError as cleanup_exc:
                    raise SourceSliceError(
                        "disclosure plan publication could not be rolled back"
                    ) from cleanup_exc
                if not engine_plan_preexisted:
                    self._plans.pop(result.plan_id, None)
            raise
        return view

    def _remember_plan_artifact_scope(
        self,
        plan_id: str,
        *,
        artifact_job: str | None,
        artifact_size: int | None,
    ) -> None:
        plan = self._plans.get(plan_id)
        if plan is None:
            raise SourceSliceError("disclosure plan artifact scope is unavailable")
        existing = (plan.artifact_job, plan.artifact_size)
        candidate = (artifact_job, artifact_size)
        if existing != (None, None) and existing != candidate:
            raise SourceSliceError("disclosure plan artifact scope changed")
        plan.artifact_job = artifact_job
        plan.artifact_size = artifact_size

    def _remember_plan(
        self,
        result: DisclosurePlanResult,
        *,
        analysis_ref: AnalysisRef,
        analysis_id: str,
        analysis_revision: str,
        projection_revision: str,
        source_revision: str,
        principal_id: str,
        content_hash: str,
        output_limit_by_anchor: Mapping[str, int],
        finding_ref_by_anchor: Mapping[str, str],
        asset_ref_by_anchor: Mapping[str, str | None],
        truncated_anchors: set[str],
    ) -> None:
        candidate = _EnginePlan(
            analysis_ref=analysis_ref,
            analysis_id=analysis_id,
            analysis_revision=analysis_revision,
            projection_revision=projection_revision,
            source_revision=source_revision,
            principal_id=principal_id,
            content_hash=content_hash,
            total_bytes=result.total_bytes,
            expiry=result.expiry_epoch_seconds,
        )
        for item in result.items:
            if not item.anchor_refs:
                raise SourceSliceError("disclosure plan item has no source anchor")
            if item.item_id in candidate.anchor_refs_by_item:
                raise SourceSliceError("disclosure plan item identity is duplicated")
            try:
                output_limit = min(
                    output_limit_by_anchor[anchor_ref]
                    for anchor_ref in item.anchor_refs
                )
                finding_refs = tuple(
                    finding_ref_by_anchor[anchor_ref]
                    for anchor_ref in item.anchor_refs
                )
                asset_refs = tuple(
                    asset_ref_by_anchor[anchor_ref]
                    for anchor_ref in item.anchor_refs
                )
            except KeyError as exc:
                raise SourceSliceError(
                    "disclosure plan item references an unknown source anchor"
                ) from exc
            if not 1 <= output_limit <= PER_CALL_MAX_BYTES:
                raise SourceSliceError("disclosure plan item has an invalid output limit")
            if (
                len(finding_refs) != len(item.anchor_refs)
                or len(asset_refs) != len(item.anchor_refs)
            ):
                raise SourceSliceError("disclosure plan item evidence subjects are inconsistent")
            interval = (item.start, item.end)
            item_is_truncated = any(
                ref in truncated_anchors
                for ref in item.anchor_refs
            )
            candidate.anchor_refs_by_item[item.item_id] = item.anchor_refs
            candidate.finding_refs_by_item[item.item_id] = finding_refs
            candidate.asset_refs_by_item[item.item_id] = asset_refs
            candidate.interval_by_item[item.item_id] = interval
            candidate.output_limit_by_item[item.item_id] = output_limit
            if item_is_truncated:
                candidate.truncated_items.add(item.item_id)

        plan = self._plans.get(result.plan_id)
        if plan is None:
            if result.plan_id in self._canceled:
                raise SourceSliceError("disclosure plan identity collides with a terminal plan")
            self._plans[result.plan_id] = candidate
            return
        if plan == candidate:
            return
        if (
            plan.analysis_ref != candidate.analysis_ref
            or plan.analysis_id != candidate.analysis_id
            or not hmac.compare_digest(plan.analysis_revision, candidate.analysis_revision)
            or not hmac.compare_digest(plan.projection_revision, candidate.projection_revision)
            or not hmac.compare_digest(plan.source_revision, candidate.source_revision)
            or plan.principal_id != candidate.principal_id
            or plan.content_hash != candidate.content_hash
            or plan.total_bytes != candidate.total_bytes
            or plan.expiry != candidate.expiry
        ):
            raise SourceSliceError("disclosure plan revision binding changed")
        if set(plan.anchor_refs_by_item) != set(candidate.anchor_refs_by_item):
            raise SourceSliceError("disclosure plan item set changed")
        raise SourceSliceError("disclosure plan item binding changed")

    @staticmethod
    def _item_subjects(
        plan: _EnginePlan,
        item_id: str,
    ) -> tuple[tuple[str, str, str | None], ...]:
        anchor_refs = plan.anchor_refs_by_item.get(item_id)
        finding_refs = plan.finding_refs_by_item.get(item_id)
        asset_refs = plan.asset_refs_by_item.get(item_id)
        if (
            not anchor_refs
            or not finding_refs
            or asset_refs is None
            or len(anchor_refs) != len(finding_refs)
            or len(anchor_refs) != len(asset_refs)
        ):
            raise SourceSliceError("disclosure plan item evidence binding changed")
        return tuple(zip(anchor_refs, finding_refs, asset_refs, strict=True))

    # -- slice ---------------------------------------------------------------------------------

    async def get_slice(
        self,
        *,
        analysis_id: str,
        analysis_ref: AnalysisRef,
        principal_id: str,
        plan_id: str,
        item_id: str,
        replacements: _SecretReplacements,
        now: int,
        protected_intervals_by_content_hash: Mapping[
            str,
            tuple[tuple[int, int], ...],
        ] | None = None,
        require_protected_content_family: bool = False,
        analysis_revision: str | None = None,
        projection_revision: str | None = None,
        post_provider_guard: PostProviderGuard | None = None,
        require_artifact_scope: bool = False,
    ) -> SourceSlice:
        self._sweep(now)
        self._require_principal(principal_id)
        plan = self._plans.get(plan_id)
        if plan is None or not hmac.compare_digest(plan.analysis_id, analysis_id):
            raise SourceSliceError("disclosure plan is unknown for this analysis")
        if plan.analysis_ref != analysis_ref:
            raise SourceSliceError("disclosure plan analysis_ref is stale")
        if not hmac.compare_digest(plan.principal_id, principal_id):
            raise SourceSliceError("disclosure plan belongs to another principal")
        if analysis_revision is not None and not hmac.compare_digest(
            plan.analysis_revision, analysis_revision
        ):
            raise SourceSliceError("disclosure plan analysis revision is stale")
        if projection_revision is not None and not hmac.compare_digest(
            plan.projection_revision, projection_revision
        ):
            raise SourceSliceError("disclosure plan projection revision is stale")
        if require_artifact_scope and (
            plan.artifact_job is None or plan.artifact_size is None
        ):
            raise SourceSliceError("disclosure plan lacks exact-job artifact scope")
        protected_intervals = (
            protected_intervals_by_content_hash.get(plan.content_hash)
            if protected_intervals_by_content_hash is not None
            else None
        )
        if require_protected_content_family and protected_intervals is None:
            raise SourceSliceError(
                "source redaction context lacks the planned content family"
            )

        expected_interval = plan.interval_by_item.get(item_id)
        output_limit = plan.output_limit_by_item.get(item_id)
        if (
            expected_interval is None
            or output_limit is None
            or not 1 <= output_limit <= PER_CALL_MAX_BYTES
        ):
            raise SourceSliceError("source artifact no longer matches the disclosure plan")
        subjects = self._item_subjects(plan, item_id)

        # Load the immutable bytes BEFORE committing, so a missing artifact never charges the budget.
        data = await self._load_source_bytes(
            content_hash=plan.content_hash,
            artifact_job=plan.artifact_job,
            artifact_size=plan.artifact_size,
            expected_size=plan.total_bytes,
        )
        index = _ByteLineIndex(data)
        mutation_now = await self._post_provider_now(
            post_provider_guard,
            now,
        )
        if (
            self._plans.get(plan_id) is not plan
            or plan.expiry <= mutation_now
        ):
            raise SourceSliceError("disclosure plan changed during artifact access")

        try:
            start, end = self._ledger.commit(plan_id, item_id, mutation_now)
        except DisclosureError as exc:
            raise SourceSliceError("disclosure plan item is unavailable") from exc
        if (start, end) != expected_interval or start >= end or end > len(data):
            raise SourceSliceError("disclosure interval no longer matches the plan")
        raw_text = data[start:end].decode("utf-8", errors="strict")
        redaction = redact_source_slice_bytes_result(
            data,
            start,
            end,
            replacements,
            max_utf8_bytes=output_limit,
            protected_intervals=protected_intervals or (),
        )
        redacted = redaction.text
        anchor_ref, finding_ref, asset_ref = subjects[0]

        try:
            budget_state = self._ledger.budget_state(
                principal_id,
                plan.content_hash,
                now=mutation_now,
            )
        except DisclosureError as exc:
            raise SourceSliceError("disclosure budget state is unavailable") from exc
        scoped_digest = self._scoped_digest(
            plan,
            plan_id=plan_id,
            item_id=item_id,
            start=start,
            end=end,
            text=redacted,
        )
        return SourceSlice(
            analysis_ref=analysis_ref,
            evidence_ref=EvidenceRef(
                analysis_id=analysis_ref.analysis_id,
                analysis_revision=analysis_ref.analysis_revision,
                projection_revision=analysis_ref.projection_revision,
                scoped_evidence_digest=scoped_digest,
                finding_id=finding_ref,
                asset_ref=asset_ref,
                coordinate_space=COORDINATE_SPACE,
                span=(start, end),
            ),
            disclosure_plan_id=plan_id,
            item_id=item_id,
            anchor_ref=anchor_ref,
            analysis_revision=plan.analysis_revision,
            projection_revision=plan.projection_revision,
            source_revision=plan.source_revision,
            coordinate_space=COORDINATE_SPACE,
            text=redacted,
            byte_start=start,
            byte_end=end,
            byte_length=end - start,
            start_line=index.line_at(start),
            end_line=index.line_at(end - 1),
            scoped_digest=scoped_digest,
            redacted=redacted != raw_text,
            truncated=item_id in plan.truncated_items or redaction.truncated,
            source_map_relation=AvailabilityState.NOT_COLLECTED,
            disclosure_committed_bytes=budget_state.committed_bytes,
            disclosure_remaining_bytes=budget_state.remaining_bytes,
        )

    def _scoped_digest(
        self,
        plan: _EnginePlan,
        *,
        plan_id: str,
        item_id: str,
        start: int,
        end: int,
        text: str,
    ) -> str:
        anchor_refs = plan.anchor_refs_by_item.get(item_id, ())
        finding_refs = plan.finding_refs_by_item.get(item_id, ())
        asset_refs = plan.asset_refs_by_item.get(item_id, ())
        if len(anchor_refs) != len(finding_refs) or len(anchor_refs) != len(asset_refs):
            raise SourceSliceError("disclosure plan item evidence binding changed")
        subjects = tuple(zip(anchor_refs, finding_refs, asset_refs, strict=True))
        payload = canonical_json_bytes(
            {
                "analysis_id": plan.analysis_id,
                "analysis_revision": plan.analysis_revision,
                "projection_revision": plan.projection_revision,
                "principal_id": plan.principal_id,
                "source_revision": plan.source_revision,
                "content_hash": plan.content_hash,
                "plan_id": plan_id,
                "item_id": item_id,
                "subjects": [
                    {
                        "anchor_ref": anchor_ref,
                        "finding_id": finding_ref,
                        "asset_ref": asset_ref,
                    }
                    for anchor_ref, finding_ref, asset_ref in subjects
                ],
                "start": start,
                "end": end,
                "text_sha256": hashlib.sha256(text.encode("utf-8")).hexdigest(),
            }
        )
        return hmac.new(
            self._scoped_digest_key,
            _SCOPED_DIGEST_MESSAGE_DOMAIN + payload,
            hashlib.sha256,
        ).hexdigest()[:32]

    # -- cancel --------------------------------------------------------------------------------

    def cancel(
        self,
        *,
        analysis_id: str,
        analysis_ref: AnalysisRef,
        principal_id: str,
        plan_id: str,
        idempotency_key: str,
        now: int,
        analysis_revision: str | None = None,
        projection_revision: str | None = None,
    ) -> CancelPlanView:
        self._sweep(now)
        self._require_principal(principal_id)
        idempotency_digest = self._cancel_digest(
            plan_id=plan_id,
            idempotency_key=idempotency_key,
        )
        prior = self._canceled.get(plan_id)
        if prior is not None:
            # Idempotent replay: a repeated cancel returns the original terminal result unchanged
            # (doc 09 sec. 9.2), still bound to the same analysis + principal.
            if not hmac.compare_digest(prior.analysis_id, analysis_id) or not hmac.compare_digest(
                prior.principal_id, principal_id
            ):
                raise SourceSliceError("disclosure plan is unknown for this analysis")
            if prior.view.analysis_ref != analysis_ref:
                raise SourceSliceError("disclosure plan analysis_ref is stale")
            if analysis_revision is not None and not hmac.compare_digest(
                prior.analysis_revision, analysis_revision
            ):
                raise SourceSliceError("disclosure plan analysis revision is stale")
            if projection_revision is not None and not hmac.compare_digest(
                prior.projection_revision, projection_revision
            ):
                raise SourceSliceError("disclosure plan projection revision is stale")
            if not hmac.compare_digest(
                prior.cancel_idempotency_digest,
                idempotency_digest,
            ):
                raise SourceSliceError("disclosure plan is unknown for this analysis")
            return prior.view
        plan = self._plans.get(plan_id)
        if plan is None or not hmac.compare_digest(plan.analysis_id, analysis_id):
            raise SourceSliceError("disclosure plan is unknown for this analysis")
        if plan.analysis_ref != analysis_ref:
            raise SourceSliceError("disclosure plan analysis_ref is stale")
        if not hmac.compare_digest(plan.principal_id, principal_id):
            raise SourceSliceError("disclosure plan belongs to another principal")
        if analysis_revision is not None and not hmac.compare_digest(
            plan.analysis_revision, analysis_revision
        ):
            raise SourceSliceError("disclosure plan analysis revision is stale")
        if projection_revision is not None and not hmac.compare_digest(
            plan.projection_revision, projection_revision
        ):
            raise SourceSliceError("disclosure plan projection revision is stale")
        try:
            result = self._ledger.cancel(plan_id, now)
        except DisclosureError as exc:
            raise SourceSliceError("disclosure plan is unknown") from exc
        self._plans.pop(plan_id, None)
        view = _to_cancel_view(result, analysis_ref=analysis_ref)
        self._canceled[plan_id] = _CanceledEnginePlan(
            analysis_id=analysis_id,
            analysis_revision=plan.analysis_revision,
            projection_revision=plan.projection_revision,
            source_revision=plan.source_revision,
            principal_id=principal_id,
            expiry=plan.expiry,
            cancel_idempotency_digest=idempotency_digest,
            view=view,
        )
        return view

    def _cancel_digest(self, *, plan_id: str, idempotency_key: object) -> bytes:
        if (
            not isinstance(idempotency_key, str)
            or not 1 <= len(idempotency_key) <= _MAX_IDEMPOTENCY_KEY_LENGTH
            or _IDEMPOTENCY_PATTERN.fullmatch(idempotency_key) is None
        ):
            raise SourceSliceError("source disclosure cancel idempotency key is invalid")
        payload = canonical_json_bytes(
            {
                "plan_id": plan_id,
                "idempotency_key": idempotency_key,
            }
        )
        return hmac.new(
            self._cancel_idempotency_key,
            _CANCEL_IDEMPOTENCY_MESSAGE_DOMAIN + payload,
            hashlib.sha256,
        ).digest()


def _same_text(left: str, right: str) -> bool:
    return hmac.compare_digest(left.encode("utf-8"), right.encode("utf-8"))


def _normalize_purpose(value: object) -> str | None:
    if value is None:
        return None
    if (
        not isinstance(value, str)
        or not 1 <= len(value) <= 160
        or _PURPOSE_PATTERN.fullmatch(value) is None
    ):
        raise SourceSliceError("source disclosure purpose must be a bounded safe token")
    return value


def _clamp(value: object, low: int, high: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        return low
    return max(low, min(high, value))


def _validated_rejection_reason(
    value: str,
) -> Literal["INVALID_SPAN", "PER_CALL_LIMIT", "BUDGET_EXCEEDED"]:
    if value == "INVALID_SPAN":
        return "INVALID_SPAN"
    if value == "PER_CALL_LIMIT":
        return "PER_CALL_LIMIT"
    if value == "BUDGET_EXCEEDED":
        return "BUDGET_EXCEEDED"
    raise SourceSliceError("disclosure plan returned an invalid rejection reason")


def _to_plan_view(
    result: DisclosurePlanResult,
    extra_rejected: list[RejectedAnchorView],
    *,
    analysis_ref: AnalysisRef,
    analysis_revision: str,
    projection_revision: str,
    source_revision: str,
) -> DisclosurePlanView:
    items = tuple(
        DisclosurePlanItemView(
            item_id=item.item_id,
            anchor_refs=item.anchor_refs,
            byte_start=item.start,
            byte_end=item.end,
            byte_length=item.byte_length,
        )
        for item in result.items
    )
    rejected = tuple(extra_rejected) + tuple(
        RejectedAnchorView(
            anchor_ref=candidate.anchor_ref,
            reason=_validated_rejection_reason(candidate.reason),
        )
        for candidate in result.rejected
    )
    return DisclosurePlanView(
        analysis_ref=analysis_ref,
        plan_id=result.plan_id,
        analysis_revision=analysis_revision,
        projection_revision=projection_revision,
        source_revision=source_revision,
        total_bytes=result.total_bytes,
        budget_bytes=result.budget_bytes,
        committed_bytes=result.committed_bytes,
        reserved_bytes=result.reserved_bytes,
        remaining_bytes=result.remaining_bytes,
        items=items,
        rejected=rejected,
        expiry_epoch_seconds=result.expiry_epoch_seconds,
    )


def _to_cancel_view(
    result: CancelResult,
    *,
    analysis_ref: AnalysisRef,
) -> CancelPlanView:
    return CancelPlanView(
        analysis_ref=analysis_ref,
        plan_id=result.plan_id,
        released_uncommitted_bytes=result.released_uncommitted_bytes,
        retained_committed_bytes=result.retained_committed_bytes,
    )
