"""Bounded remote map parsing with parent-owned acquisition and policy.

Discovery/inline decoding and external map parsing use reusable worker pools.
External acquisition is an async descriptor stream: only the parent performs
network I/O, and only authenticated artifact references enter parse workers.
"""

from __future__ import annotations

import asyncio
import hashlib
from collections.abc import AsyncIterator, Awaitable, Callable, Iterable, Iterator
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import TYPE_CHECKING, cast
from urllib.parse import urljoin, urlsplit

from bundleInspector.config import Config
from bundleInspector.core.asset_executor import (
    SlotOutcome,
    WorkerFailure,
    run_configured_asset_slots,
)
from bundleInspector.core.isolated_sourcemap import supports_local_sourcemap_worker
from bundleInspector.core.remote_asset_lifetime import SourceMapSnapshotReference
from bundleInspector.core.text_decode import asset_text_encoding, decode_js_bytes
from bundleInspector.normalizer.sourcemap import (
    SourceMapDiagnostic,
    SourceMapInfo,
    SourceMapResolver,
    sourcemap_header_reference,
    sourcemap_probe_url,
)
from bundleInspector.storage.artifact_store import ArtifactStore
from bundleInspector.storage.atomic import AtomicCommitError, UnsafePathError
from bundleInspector.storage.models import JSAsset, LoadMethod
from bundleInspector.storage.source_reference import SourceReference, SourceUnavailable
from bundleInspector.storage.sourcemap_reference import SourceMapReference, SourceMapUnavailable
from bundleInspector.storage.worker_transport import WorkerResourceError

if TYPE_CHECKING:
    from bundleInspector.core.orchestrator import Orchestrator

_artifacts: ArtifactStore | None = None
_DIAGNOSTICS = {"vlq_unterminated_value", "vlq_invalid_character", "vlq_value_too_long"}
_RESOLUTION_REASONS = {
    "inline_decode_or_parse_error", "invalid_sourcemap_url", "malformed_sourcemap",
    "client_unavailable", "out_of_scope_redirect", "out_of_scope_url", "unsafe_redirect",
    "unsafe_url", "redirect_limit", "redirect_not_followed", "redirect_missing_location",
    "invalid_redirect_url", "http_status", "response_too_large", "fetch_error",
    # Reasons the resolver reports through the shared redirect chain
    # (``safe_http.RedirectChain.admit``) and its throttling relabel. Omitting one makes
    # ``_validate_result`` refuse a legitimate worker diagnostic;
    # ``test_every_resolver_failure_reason_is_accepted`` pins the two sets together.
    "url_invalid", "redirect_loop", "redirect_ceiling", "server_throttled",
}
_SNAPSHOT_HOOKS = dict(vars(SourceMapSnapshotReference))
_MAP_INFO_HOOKS = {
    name: vars(SourceMapInfo)[name] for name in ("to_dict", "from_dict")
}


@dataclass(frozen=True)
class RemoteSourceMapRequest:
    index: int
    asset: JSAsset = field(repr=False)
    source: SourceReference
    base_count: int
    supplemental_limit: int
    # The size limit of an inline map of this asset, as the controller decided it (F-05 lifts it
    # for a first-party asset); None keeps the resolver's own bound.
    max_sourcemap_bytes: int | None = None


@dataclass(frozen=True)
class RemoteMapCandidate:
    url: str | None = None
    raw: SourceMapReference | None = None
    failure: SourceMapDiagnostic | None = None
    # The size limit the map was fetched under (its final URL's, F-05); None keeps the resolver's
    # own bound.
    max_bytes: int | None = None


@dataclass(frozen=True)
class RemoteMapParseRequest:
    index: int
    asset: JSAsset = field(repr=False)
    candidates: tuple[RemoteMapCandidate, ...]
    supplemental_limit: int
    # The candidate came from an unannounced `<script>.map` request: a body that is not a
    # source map then means "no map", not a failed resolution.
    probe: bool = False

    @property
    def referenced_bytes(self) -> int:
        return sum(candidate.raw.size for candidate in self.candidates if candidate.raw is not None)


@dataclass(frozen=True)
class RemoteSourceMapResult:
    index: int
    asset_id: str
    content_hash: str
    source_hash: str
    status: str
    reference: str | None = field(default=None, repr=False)
    raw: SourceMapReference | None = None
    snapshot: SourceMapSnapshotReference | None = None
    url: str | None = None
    diagnostics: tuple[str, ...] = ()
    failures: tuple[SourceMapDiagnostic, ...] = ()
    supplemental_bytes: int = 0
    supplemental_skipped: int = 0
    reason: str | None = None


@dataclass(frozen=True)
class SnapshotValidationRequest:
    index: int
    asset: JSAsset = field(repr=False)
    snapshot: SourceMapSnapshotReference


@dataclass(frozen=True)
class SnapshotValidationResult:
    index: int
    snapshot: SourceMapSnapshotReference
    valid: bool
    fatal: bool = False


# A probe is a speculative request. Once this many scripts of one directory had no sibling
# map - and none in that directory ever had one - the directory is not probed again in the job.
SOURCEMAP_PROBE_DIRECTORY_MISS_LIMIT = 8
# Normalize-owned checkpoint key: the probe ledger of the durably normalized scripts, from which
# a resumed job continues the same budget.
SOURCEMAP_PROBE_LEDGER_STATE_KEY = "sourcemap_probe_ledger"
_PROBE_LEDGER_VERSION = 1
_INLINE_ASSET_MARKER = "__bi_inline="


class UndeclaredSourceMapPolicy:
    """Decides how a script without a ``sourceMappingURL`` directive may still name its map.

    Order: a ``SourceMap`` / ``X-SourceMap`` response header (a declaration), else - when
    enabled - one request for the conventional ``<script>.map``. Probing is limited to
    first-party scripts that were actually served over HTTP, and to directories that have not
    already shown they publish no maps. The instance is shared by the in-process and the
    isolated preparation paths.

    The probe budget belongs to the job, not to one normalize call: the orchestrator keeps one
    instance for every normalize call of a run (the collected scripts and each dependency-frontier
    round) and checkpoints its ledger, from which a resumed run continues (:meth:`restore`). The
    ledger keeps, per script (content hash), its directory and the probe misses / map hits of its
    latest normalization, and the directory budget is the sum over the ledger. A script that is
    normalized again first drops its entry (:meth:`forget`), so no outcome is counted twice. Only
    while probing is enabled does any decision read the budget, so only then is it kept.
    """

    def __init__(self, config: Config) -> None:
        self._probe_enabled = bool(
            config.parser.resolve_sourcemaps and config.parser.probe_sourcemaps
        )
        # directory -> [misses, hits], the sum of the ledger entries: what a decision reads.
        self._directories: dict[str, list[int]] = {}
        # script key -> (directory, misses, hits) of the script's latest normalization.
        self._ledger: dict[str, tuple[str, int, int]] = {}

    @staticmethod
    def _directory(url: str) -> str:
        try:
            parts = urlsplit(url)
        except ValueError:
            # Not a parseable URL: it is a directory of its own for the probe budget.
            return url
        return f"{parts.scheme.lower()}://{parts.netloc.lower()}{parts.path[: parts.path.rfind('/') + 1]}"

    @staticmethod
    def _key(asset: JSAsset) -> str:
        # The content hash is the normalize stage's identity of a script (and survives a resume);
        # a URL can never collide with a hex digest.
        return asset.content_hash or asset.url

    def directory(self, asset: JSAsset) -> str:
        """The budget directory an outcome of ``asset`` is accounted against."""
        return self._directory(asset.url)

    def _probe_target(self, asset: JSAsset) -> str | None:
        if (
            not self._probe_enabled
            or not asset.is_first_party
            # Only a script this job fetched over HTTP has a sibling to ask for.
            or not asset.headers
            or asset.status_code != 200
            or asset.load_method == LoadMethod.INLINE
            or _INLINE_ASSET_MARKER in asset.url
        ):
            return None
        return sourcemap_probe_url(asset.url)

    def plan(self, asset: JSAsset) -> tuple[str, str] | None:
        """``("header", reference)``, ``("probe", url)`` or ``None`` for one directive-less asset."""
        reference = sourcemap_header_reference(asset.headers)
        if reference is not None:
            return "header", reference
        target = self._probe_target(asset)
        if target is None:
            return None
        misses, hits = self._directories.get(self._directory(asset.url), (0, 0))
        if hits == 0 and misses >= SOURCEMAP_PROBE_DIRECTORY_MISS_LIMIT:
            return None
        return "probe", target

    def decided(self, asset: JSAsset, *, probes: int, declared: int) -> bool:
        """Whether :meth:`plan` for ``asset`` is already final although ``probes`` probe outcomes
        and ``declared`` declared-map outcomes of its directory are still in flight.

        An outcome in flight can only add a miss (a probe) or a hit, so the plan is final when the
        directory already has a hit, or when even all those probes missing would stay within
        budget; otherwise it depends on them, and planning must wait for them.
        """
        if (
            not (probes or declared)
            or sourcemap_header_reference(asset.headers) is not None
            or self._probe_target(asset) is None
        ):
            return True
        misses, hits = self._directories.get(self._directory(asset.url), (0, 0))
        return hits > 0 or misses + probes < SOURCEMAP_PROBE_DIRECTORY_MISS_LIMIT

    def _account(self, asset: JSAsset, misses: int, hits: int) -> None:
        key = self._key(asset)
        directory = self._directory(asset.url)
        entry = self._ledger.get(key)
        if entry is not None and entry[0] != directory:
            self._drop(key)
            entry = None
        previous_misses, previous_hits = (entry[1], entry[2]) if entry is not None else (0, 0)
        self._ledger[key] = (directory, previous_misses + misses, previous_hits + hits)
        state = self._directories.setdefault(directory, [0, 0])
        state[0] += misses
        state[1] += hits

    def _drop(self, key: str) -> None:
        entry = self._ledger.pop(key, None)
        if entry is None:
            return
        directory, misses, hits = entry
        state = self._directories[directory]
        state[0] -= misses
        state[1] -= hits
        if state == [0, 0]:
            del self._directories[directory]

    def record_probe(self, asset: JSAsset, found: bool) -> None:
        """Account one probe outcome against the asset's directory."""
        if self._probe_enabled:
            self._account(asset, 0 if found else 1, 1 if found else 0)

    def note_declared(self, asset: JSAsset) -> None:
        """A declared map resolved here: this directory publishes maps, keep probing it."""
        if self._probe_enabled:
            self._account(asset, 0, 1)

    def forget(self, asset: JSAsset) -> None:
        """``asset`` is normalized (again): what an earlier normalization of it recorded no longer counts."""
        self._drop(self._key(asset))

    def checkpoint_state(self, excluding: Iterable[JSAsset] = ()) -> dict[str, object] | None:
        """The ledger for a normalize checkpoint, without ``excluding`` (scripts whose normalization is
        not durable yet), in a canonical order; ``None`` while probing is disabled (nothing to keep)."""
        if not self._probe_enabled:
            return None
        skipped = {self._key(asset) for asset in excluding}
        directories: dict[str, dict[str, list[int]]] = {}
        for key in sorted(self._ledger):
            if key in skipped:
                continue
            directory, misses, hits = self._ledger[key]
            directories.setdefault(directory, {})[key] = [misses, hits]
        return {
            "version": _PROBE_LEDGER_VERSION,
            "directories": {directory: directories[directory] for directory in sorted(directories)},
        }

    def restore(self, state: object) -> bool:
        """Continue the budget of a checkpointed ledger (:meth:`checkpoint_state`).

        All or nothing: a state of any other shape is rejected and leaves the budget as it was.
        Returns whether the state was accepted.
        """
        if (
            not isinstance(state, dict)
            or set(state) != {"version", "directories"}
            or type(state["version"]) is not int
            or state["version"] != _PROBE_LEDGER_VERSION
            or not isinstance(state["directories"], dict)
        ):
            return False
        ledger: dict[str, tuple[str, int, int]] = {}
        for directory, scripts in state["directories"].items():
            if type(directory) is not str or not directory or not isinstance(scripts, dict) or not scripts:
                return False
            for key, counts in scripts.items():
                if (
                    type(key) is not str
                    or not key
                    or key in ledger
                    or type(counts) is not list
                    or len(counts) != 2
                    or any(type(count) is not int or count < 0 for count in counts)
                    or not any(counts)
                ):
                    return False
                ledger[key] = (directory, counts[0], counts[1])
        if not self._probe_enabled:
            return True
        for key in sorted(ledger):
            self._drop(key)
            directory, misses, hits = ledger[key]
            self._ledger[key] = ledger[key]
            budget = self._directories.setdefault(directory, [0, 0])
            budget[0] += misses
            budget[1] += hits
        return True


def supports_remote_sourcemap_worker(store: ArtifactStore, resolver: SourceMapResolver) -> bool:
    return (
        type(resolver) is SourceMapResolver
        and supports_local_sourcemap_worker(store, type(resolver))
        and all(vars(SourceMapSnapshotReference).get(name) is value
                for name, value in _SNAPSHOT_HOOKS.items())
        and all(vars(SourceMapInfo).get(name) is value for name, value in _MAP_INFO_HOOKS.items())
        and not any(callable(value) and name in vars(SourceMapResolver)
                    for name, value in vars(resolver).items())
    )


def initialize_remote_sourcemap_worker(artifact_path: Path) -> None:
    global _artifacts
    _artifacts = ArtifactStore.attach(artifact_path)


def validate_snapshot_task(request: SnapshotValidationRequest) -> SnapshotValidationResult:
    assert _artifacts is not None
    try:
        if type(request.snapshot) is not SourceMapSnapshotReference:
            raise SourceMapUnavailable()
        asyncio.run(request.snapshot.load(_artifacts, request.asset))
    except (AtomicCommitError, UnsafePathError):
        return SnapshotValidationResult(request.index, request.snapshot, False, True)
    except SourceMapUnavailable:
        return SnapshotValidationResult(request.index, request.snapshot, False)
    return SnapshotValidationResult(request.index, request.snapshot, True)


async def validate_restored_sourcemaps(owner: Orchestrator) -> None:
    """Batch full restored-snapshot validation before metadata commits use it."""
    pending = [
        (asset, cast(SourceMapSnapshotReference, owner._sourcemaps[asset.content_hash])) for asset in owner._assets
        if type(owner._sourcemaps.get(asset.content_hash)) is SourceMapSnapshotReference
    ]
    if not pending:
        return
    assert owner._artifact_store is not None
    delivered: set[int] = set()

    async def receive(outcome: SlotOutcome) -> bool:
        if (
            type(outcome.index) is not int or not 0 <= outcome.index < len(pending)
            or outcome.index in delivered
        ):
            raise WorkerFailure("sourcemap_result_identity_invalid")
        asset, reference = pending[outcome.index]
        value = outcome.value
        if outcome.error is None:
            if (
                type(value) is not SnapshotValidationResult or type(value.index) is not int
                or value.index != outcome.index or value.snapshot != reference
                or type(value.valid) is not bool or type(value.fatal) is not bool
            ):
                raise WorkerFailure("sourcemap_result_identity_invalid")
            if value.fatal:
                raise WorkerFailure("sourcemap_storage_integrity_failed")
        if outcome.error is None and value.valid:
            owner._asset_bodies._remember_validated_snapshot(asset, reference)
        else:
            # Retain the original descriptor. Its next metadata/analysis use
            # observes unavailability through the existing per-asset contract.
            owner._asset_bodies._remember_rejected_snapshot(asset, reference)
        delivered.add(outcome.index)
        return False

    await run_configured_asset_slots(
        validate_snapshot_task,
        (SnapshotValidationRequest(index, asset.model_copy(update={
            "content": b"", "sourcemap_content": None,
        }), reference) for index, (asset, reference) in enumerate(pending)),
        config=owner.config, initializer=initialize_remote_sourcemap_worker,
        initargs=(owner._artifact_store.base_path,), on_result=receive, retain_values=False,
        referenced_input_bytes=lambda request: request.snapshot.size,
    )
    if len(delivered) != len(pending):
        raise WorkerFailure("sourcemap_result_missing")


def _result(
    request: RemoteSourceMapRequest | RemoteMapParseRequest, status: str, *,
    reference: str | None = None, raw: SourceMapReference | None = None,
    snapshot: SourceMapSnapshotReference | None = None, url: str | None = None,
    diagnostics: tuple[str, ...] = (), failures: tuple[SourceMapDiagnostic, ...] = (),
    supplemental_bytes: int = 0, supplemental_skipped: int = 0, reason: str | None = None,
) -> RemoteSourceMapResult:
    asset = request.asset
    return RemoteSourceMapResult(
        request.index, asset.id, asset.content_hash,
        asset.normalized_hash or asset.content_hash, status, reference=reference, raw=raw,
        snapshot=snapshot, url=url, diagnostics=diagnostics, failures=failures,
        supplemental_bytes=supplemental_bytes, supplemental_skipped=supplemental_skipped, reason=reason,
    )


def _merge_supplemental(
    primary: SourceMapInfo, others: Iterable[SourceMapInfo], *, limit: int,
) -> tuple[int, int]:
    resolver = SourceMapResolver()
    supplemental: dict[str, str] = {}
    retained = skipped = 0
    for candidate in others:
        for source_path, source_content in resolver.get_original_sources(candidate).items():
            key = source_path
            existing = supplemental.get(key)
            if existing is not None and existing != source_content:
                digest = hashlib.sha256(source_content.encode("utf-8", "surrogatepass")).hexdigest()[:16]
                key = f"{source_path}#bundleinspector-source={digest}"
            if supplemental.get(key) == source_content:
                continue
            size = len(source_content.encode("utf-8", "surrogatepass"))
            if retained + size > limit:
                skipped += 1
                continue
            supplemental[key] = source_content
            retained += size
    primary.supplemental_sources.update(supplemental)
    return retained, skipped


def _store_prepared(
    request: RemoteSourceMapRequest | RemoteMapParseRequest,
    info: SourceMapInfo, raw: SourceMapReference | None, *,
    failures: tuple[SourceMapDiagnostic, ...] = (),
    supplemental_bytes: int = 0, supplemental_skipped: int = 0,
) -> RemoteSourceMapResult:
    assert _artifacts is not None
    try:
        if raw is None:
            if not info.content:
                return _result(request, "fallback")
            body = info.content.encode("utf-8")
            raw = SourceMapReference(
                request.asset.id, request.asset.content_hash,
                hashlib.sha256(body).hexdigest(), len(body),
            )
            stored_hash = asyncio.run(_artifacts.store_sourcemap(body, request.asset.content_hash))
            if stored_hash != raw.map_digest[:16]:
                raise SourceMapUnavailable()
        snapshot = asyncio.run(SourceMapSnapshotReference.store(_artifacts, request.asset, info))
        # A private receipt represents the same full schema validation formerly
        # performed during every parent metadata commit.
        asyncio.run(snapshot.load(_artifacts, request.asset))
    except (AtomicCommitError, UnsafePathError):
        return _result(request, "fatal")
    except MemoryError:
        raise
    except Exception:
        return _result(request, "fallback")
    return _result(
        request, "resolved", raw=raw, snapshot=snapshot, url=info.url,
        diagnostics=tuple(sorted(set(info.diagnostics))), failures=failures,
        supplemental_bytes=supplemental_bytes, supplemental_skipped=supplemental_skipped,
    )


def discover_remote_sourcemap_task(request: RemoteSourceMapRequest) -> RemoteSourceMapResult:
    assert _artifacts is not None
    try:
        if type(request.source) is not SourceReference:
            raise SourceUnavailable()
        body = asyncio.run(request.source.load(_artifacts, request.asset))
    except (AtomicCommitError, UnsafePathError):
        return _result(request, "fatal")
    except SourceUnavailable:
        return _result(request, "input_failed", reason="asset_source_unavailable")
    resolver = SourceMapResolver()
    reference = resolver.find_sourcemap_url(
        decode_js_bytes(body, encoding=asset_text_encoding(request.asset))
    )
    if reference is None:
        return _result(request, "not_found")
    match = resolver.DATA_SOURCEMAP_PATTERN.match(reference)
    if match is None:
        return _result(request, "external", reference=reference)
    info = resolver._parse_inline_sourcemap(
        match.group("payload"), base64_encoded=bool(match.group("base64")),
        max_bytes=request.max_sourcemap_bytes,
    )
    if info is None:
        failure = SourceMapDiagnostic(
            "failed", True, "inline_decode_or_parse_error", "[inline-source-map]",
        )
        return _result(request, "failed", failures=(failure,) * request.base_count)
    retained, skipped = _merge_supplemental(
        info, (info for _ in range(request.base_count - 1)), limit=request.supplemental_limit,
    )
    return _store_prepared(
        request, info, None, supplemental_bytes=retained, supplemental_skipped=skipped,
    )


def _load_candidate(asset: JSAsset, candidate: RemoteMapCandidate) -> tuple[SourceMapInfo | None, SourceMapDiagnostic]:
    assert _artifacts is not None
    if type(candidate.raw) is not SourceMapReference:
        raise SourceMapUnavailable()
    bound = asset.model_copy(update={
        "sourcemap_content": None, "sourcemap_hash": candidate.raw.map_digest[:16],
    })
    body = asyncio.run(candidate.raw.load(_artifacts, bound))
    resolver = SourceMapResolver(max_sourcemap_bytes=candidate.max_bytes)
    info = resolver.parse_content(body.decode("utf-8"), url=candidate.url, is_inline=False)
    return info, resolver.last_diagnostic


def parse_remote_sourcemaps_task(request: RemoteMapParseRequest) -> RemoteSourceMapResult:
    failures: list[SourceMapDiagnostic] = []
    valid: list[int] = []
    primary = None
    primary_index = None
    primary_key = None
    try:
        for index, candidate in enumerate(request.candidates):
            if candidate.failure is not None:
                failures.append(candidate.failure)
                continue
            info, diagnostic = _load_candidate(request.asset, candidate)
            if info is None:
                failures.append(diagnostic)
                continue
            valid.append(index)
            assert candidate.raw is not None
            key = (info.url or "", candidate.raw.map_digest)
            if primary_key is None or key < primary_key:
                primary, primary_index, primary_key = info, index, key
        if primary is None:
            if request.probe:
                return _result(request, "not_found")
            return _result(
                request, "failed" if failures else "not_found", failures=tuple(failures),
            )

        assert primary_index is not None

        def others() -> Iterator[SourceMapInfo]:
            for index in valid:
                if index == primary_index:
                    continue
                info, _diagnostic = _load_candidate(request.asset, request.candidates[index])
                if info is None:
                    # The first pass accepted these exact immutable bytes.
                    raise SourceMapUnavailable()
                yield info

        retained, skipped = _merge_supplemental(primary, others(), limit=request.supplemental_limit)
        return _store_prepared(
            request, primary, request.candidates[primary_index].raw,
            failures=tuple(failures), supplemental_bytes=retained, supplemental_skipped=skipped,
        )
    except (AtomicCommitError, UnsafePathError):
        return _result(request, "fatal")
    except SourceMapUnavailable:
        return _result(request, "input_failed", reason="asset_sourcemap_unavailable")


def _validate_result(
    value: object, *, index: int, asset: JSAsset, base_count: int, supplemental_limit: int,
) -> RemoteSourceMapResult:
    if (
        type(value) is not RemoteSourceMapResult or type(value.index) is not int
        or value.index != index
        or (value.asset_id, value.content_hash, value.source_hash)
        != (asset.id, asset.content_hash, asset.normalized_hash or asset.content_hash)
        or type(value.status) is not str
        or value.status not in {"resolved", "not_found", "failed", "external", "fallback", "fatal", "input_failed"}
        or (value.reason is not None and type(value.reason) is not str)
        or type(value.diagnostics) is not tuple or len(value.diagnostics) > len(_DIAGNOSTICS)
        or any(type(code) is not str or code not in _DIAGNOSTICS for code in value.diagnostics)
        or type(value.failures) is not tuple or len(value.failures) > base_count
        or type(value.supplemental_bytes) is not int
        or not 0 <= value.supplemental_bytes <= supplemental_limit
        or type(value.supplemental_skipped) is not int or value.supplemental_skipped < 0
    ):
        raise WorkerFailure("sourcemap_result_identity_invalid")
    for failure in value.failures:
        if (
            type(failure) is not SourceMapDiagnostic or failure.status != "failed"
            or failure.discovered is not True or type(failure.reason) is not str
            or failure.reason not in _RESOLUTION_REASONS
            or (failure.reference is not None and type(failure.reference) is not str)
            or (failure.http_status is not None and type(failure.http_status) is not int)
        ):
            raise WorkerFailure("sourcemap_result_diagnostic_invalid")
    if value.status == "fatal":
        raise WorkerFailure("sourcemap_storage_integrity_failed")
    if value.status == "resolved":
        if (
            type(value.raw) is not SourceMapReference
            or type(value.snapshot) is not SourceMapSnapshotReference
            or (value.url is not None and type(value.url) is not str)
            or value.reference is not None or value.reason is not None
        ):
            raise WorkerFailure("sourcemap_result_reference_invalid")
        for reference in (value.raw, value.snapshot):
            try:
                reference.__post_init__()
            except SourceMapUnavailable:
                raise WorkerFailure("sourcemap_result_reference_invalid") from None
            if (reference.asset_id, reference.content_hash) != (asset.id, asset.content_hash):
                raise WorkerFailure("sourcemap_result_reference_invalid")
    elif (
        value.raw is not None or value.snapshot is not None or value.url is not None
        or value.diagnostics or value.supplemental_bytes or value.supplemental_skipped
        or (value.status == "external" and (type(value.reference) is not str or not value.reference))
        or (value.status != "external" and value.reference is not None)
        or (value.status == "input_failed" and value.reason not in {
            "asset_source_unavailable", "asset_sourcemap_unavailable",
        })
        or (value.status != "input_failed" and value.reason is not None)
        or (value.status == "failed" and not value.failures)
        or (value.status not in {"resolved", "failed"} and value.failures)
    ):
        raise WorkerFailure("sourcemap_result_invalid")
    return value


async def prepare_remote_sourcemaps(
    assets: list[JSAsset], *, config: Config, store: ArtifactStore,
    sources: dict[str, SourceReference], resolver: SourceMapResolver,
    base_cap: int, supplemental_limit: int,
    acquire: Callable[[Awaitable[tuple[str, str] | None], JSAsset, str], Awaitable[tuple[str, str] | None]],
    on_result: Callable[[str, SlotOutcome], None] | None = None,
    undeclared: UndeclaredSourceMapPolicy | None = None,
    supplemental_limit_for: Callable[[JSAsset], int] | None = None,
) -> dict[str, SlotOutcome]:
    """Prepare native maps; one descriptor per idle slot, no map-body results.

    ``undeclared`` enables the header / conventional-sibling discovery for assets whose source
    carries no directive; without it those assets stay ``not_found`` exactly as before. Every
    map request - declared, header-linked or probed - follows redirects only as the crawler's
    redirect policy allows (and never further than the resolver's own bound).
    ``supplemental_limit_for`` gives an asset's own supplemental-source budget (F-05 §10);
    without it every asset has ``supplemental_limit``. The map size limits are the resolver's
    (``SourceMapResolver.map_byte_limit``), carried to the workers in each request.
    """
    follow_redirects = config.crawler.follow_redirects
    max_redirects = config.crawler.max_redirects

    def limit_of(asset: JSAsset) -> int:
        return supplemental_limit if supplemental_limit_for is None else supplemental_limit_for(asset)

    def discovery_request(index: int, asset: JSAsset) -> RemoteSourceMapRequest:
        return RemoteSourceMapRequest(
            index, asset, sources[asset.id], len(bases[index]), limit_of(asset),
            resolver.map_byte_limit(asset.url),
        )

    bases = [
        sorted({asset.url, *(entry.url for entry in asset.provenance if entry.url)})[:base_cap]
        for asset in assets
    ]
    results: dict[str, SlotOutcome] = {}
    external: dict[int, str] = {}
    # Directive-less assets keep their `not_found` outcome until header/probe discovery ran.
    directiveless: dict[int, SlotOutcome] = {}
    delivered: set[int] = set()

    def completed(asset_id: str, outcome: SlotOutcome) -> None:
        results[asset_id] = outcome
        if on_result is not None:
            on_result(asset_id, outcome)

    async def discovered(outcome: SlotOutcome) -> bool:
        if (
            type(outcome.index) is not int or not 0 <= outcome.index < len(assets)
            or outcome.index in delivered
        ):
            raise WorkerFailure("sourcemap_result_identity_invalid")
        asset = assets[outcome.index]
        if outcome.error is None:
            value = _validate_result(
                outcome.value, index=outcome.index, asset=asset,
                base_count=len(bases[outcome.index]), supplemental_limit=limit_of(asset),
            )
            if value.status == "external":
                assert value.reference is not None
                external[outcome.index] = value.reference
            elif value.status == "not_found" and undeclared is not None:
                directiveless[outcome.index] = outcome
            else:
                if value.status == "resolved" and undeclared is not None:
                    undeclared.note_declared(asset)
                completed(asset.id, outcome)
        else:
            completed(asset.id, outcome)
        delivered.add(outcome.index)
        return False

    await run_configured_asset_slots(
        discover_remote_sourcemap_task,
        (discovery_request(index, asset) for index, asset in enumerate(assets)),
        config=config, initializer=initialize_remote_sourcemap_worker, initargs=(store.base_path,),
        on_result=discovered, retain_values=False,
        referenced_input_bytes=lambda request: request.source.size,
    )
    if len(delivered) != len(assets):
        raise WorkerFailure("sourcemap_result_missing")
    if undeclared is not None and directiveless and not external:
        # Without a plan for any of them nothing is dispatched, so no outcome can change a plan:
        # "no plan now" means no network work at all.
        if not any(undeclared.plan(assets[index]) for index in directiveless):
            for index in sorted(directiveless):
                completed(assets[index].id, directiveless[index])
            return results
    if not external and not directiveless:
        return results
    order = sorted({*external, *directiveless})
    # Slot index -> asset index of every request actually handed to a parse worker.
    dispatched: list[int] = []
    probed: set[int] = set()
    delivered.clear()
    candidate_bindings: dict[int, tuple[RemoteMapCandidate, ...]] = {}
    # Outcomes the parse workers still owe the probe budget, per directory: [probes, declared
    # maps]. A probe decision that one of them can still change waits for it, so every decision
    # is the one a strictly sequential preparation makes - whatever the worker count and the order
    # in which results arrive (a later decision never sees fewer earlier outcomes).
    owed: dict[str, list[int]] = {}
    owed_by: dict[int, tuple[str, int]] = {}
    outcome_recorded = asyncio.Event()

    async def acquired_payloads() -> AsyncIterator[RemoteMapParseRequest]:
        for index in order:
            asset = assets[index]
            candidates = []
            fallback = False
            references: list[tuple[str, str]] = []
            probe = False
            if index in external:
                references = [(base, external[index]) for base in bases[index]]
            else:
                assert undeclared is not None
                while True:
                    probes, declared_maps = owed.get(undeclared.directory(asset), (0, 0))
                    if undeclared.decided(asset, probes=probes, declared=declared_maps):
                        break
                    outcome_recorded.clear()
                    await outcome_recorded.wait()
                plan = undeclared.plan(asset)
                if plan is None:
                    completed(asset.id, directiveless[index])
                    continue
                if plan[0] == "header":
                    # The header belongs to the response of the asset's own URL.
                    references = [(asset.url, plan[1])]
                else:
                    probe = True
                    acquired = await acquire(
                        resolver.probe_sourcemap_content(
                            asset.url,
                            follow_redirects=follow_redirects,
                            max_redirects=max_redirects,
                        ),
                        asset,
                        asset.url,
                    )
                    if acquired is None:
                        undeclared.record_probe(asset, False)
                        completed(asset.id, directiveless[index])
                        continue
                    content, final_url = acquired
                    body = content.encode("utf-8")
                    reference = SourceMapReference(
                        asset.id, asset.content_hash, hashlib.sha256(body).hexdigest(), len(body),
                    )
                    try:
                        stored_hash = await store.store_sourcemap(body, asset.content_hash)
                        if stored_hash != reference.map_digest[:16]:
                            raise SourceMapUnavailable()
                    except (AtomicCommitError, UnsafePathError, MemoryError):
                        raise
                    except Exception:
                        fallback = True
                    else:
                        candidates.append(RemoteMapCandidate(
                            url=final_url, raw=reference,
                            max_bytes=resolver.map_byte_limit(final_url),
                        ))
                    del body, content, acquired
            for base, declared in references:
                try:
                    url = urljoin(base, declared)
                except (TypeError, ValueError):
                    resolver._record_failure("invalid_sourcemap_url", declared)
                    candidates.append(RemoteMapCandidate(failure=resolver.last_diagnostic))
                    continue
                acquired = await acquire(
                    resolver._fetch_sourcemap_content(
                        url, follow_redirects=follow_redirects, max_redirects=max_redirects,
                    ),
                    asset,
                    base,
                )
                if acquired is None:
                    candidates.append(RemoteMapCandidate(failure=resolver.last_diagnostic))
                    continue
                content, final_url = acquired
                body = content.encode("utf-8")
                reference = SourceMapReference(
                    asset.id, asset.content_hash, hashlib.sha256(body).hexdigest(), len(body),
                )
                try:
                    stored_hash = await store.store_sourcemap(body, asset.content_hash)
                    if stored_hash != reference.map_digest[:16]:
                        raise SourceMapUnavailable()
                except (AtomicCommitError, UnsafePathError, MemoryError):
                    raise
                except Exception:
                    fallback = True
                    break
                candidates.append(RemoteMapCandidate(
                    url=final_url, raw=reference, max_bytes=resolver.map_byte_limit(final_url),
                ))
                del body, content, acquired
            if fallback:
                completed(asset.id, SlotOutcome(index, value=_result(
                    discovery_request(index, asset), "fallback",
                )))
                # Keep the async stream's slot indices stable with an empty task.
                candidates = []
            candidate_bindings[index] = tuple(candidates)
            dispatched.append(index)
            if probe:
                probed.add(index)
            if undeclared is not None and not fallback:
                # Its result records a probe outcome or a declared hit (`parsed`).
                owed_entry = (undeclared.directory(asset), 0 if probe else 1)
                owed.setdefault(owed_entry[0], [0, 0])[owed_entry[1]] += 1
                owed_by[index] = owed_entry
            yield RemoteMapParseRequest(
                index, asset, tuple(candidates), limit_of(asset), probe=probe,
            )
            del candidates

    async def parsed(outcome: SlotOutcome) -> bool:
        if (
            type(outcome.index) is not int or not 0 <= outcome.index < len(dispatched)
            or outcome.index in delivered
        ):
            raise WorkerFailure("sourcemap_result_identity_invalid")
        index = dispatched[outcome.index]
        asset = assets[index]
        candidates = candidate_bindings.pop(index)
        resolved = False
        if outcome.error is None:
            value = _validate_result(
                outcome.value, index=index, asset=asset,
                base_count=len(bases[index]), supplemental_limit=limit_of(asset),
            )
            if value.status == "resolved" and not any(
                candidate.raw == value.raw and candidate.url == value.url for candidate in candidates
            ):
                raise WorkerFailure("sourcemap_result_reference_invalid")
            resolved = value.status == "resolved"
        if undeclared is not None and asset.id not in results:
            if index in probed:
                undeclared.record_probe(asset, resolved)
            elif resolved:
                undeclared.note_declared(asset)
        owed_entry = owed_by.pop(index, None)
        if owed_entry is not None:
            pending = owed[owed_entry[0]]
            pending[owed_entry[1]] -= 1
            if pending == [0, 0]:
                del owed[owed_entry[0]]
            outcome_recorded.set()
        if asset.id not in results:
            completed(asset.id, replace(outcome, index=index))
        delivered.add(outcome.index)
        return False

    await run_configured_asset_slots(
        parse_remote_sourcemaps_task, acquired_payloads(),
        config=config, initializer=initialize_remote_sourcemap_worker, initargs=(store.base_path,),
        on_result=parsed, retain_values=False,
        referenced_input_bytes=lambda request: request.referenced_bytes,
    )
    if len(delivered) != len(dispatched):
        raise WorkerFailure("sourcemap_result_missing")
    return results


def apply_remote_sourcemap_preparation(
    owner: Orchestrator, asset: JSAsset, outcome: SlotOutcome, *,
    base_cap: int, supplemental_limit: int,
) -> bool | None:
    """Apply only reference metadata and preserve the existing issue contract.

    None requests the original custom/persistence fallback. A boolean is the
    existing retryable-normalization-failure value used by checkpoint admission.
    """
    from bundleInspector.core.progress import PipelineStage

    result = outcome.value
    if outcome.error is None and result.status == "fallback":
        return None
    base_count = len({asset.url, *(entry.url for entry in asset.provenance if entry.url)})
    if base_count > base_cap:
        owner._add_completeness_issue(
            code="sourcemap_provenance_bases_truncated", stage=PipelineStage.NORMALIZE.value,
            message="Source-map resolution exceeded its provenance-base budget",
            affected_count=base_count - base_cap,
            details={"base_count": base_count, "base_cap": base_cap},
        )
    if outcome.error is not None or result.status == "input_failed":
        code = (
            outcome.error.code if isinstance(outcome.error, WorkerResourceError)
            else "sourcemap_worker_timeout" if isinstance(outcome.error, TimeoutError)
            else "sourcemap_worker_failed" if outcome.error is not None
            else result.reason
        )
        owner._add_completeness_issue(
            code=code, stage=PipelineStage.NORMALIZE.value,
            message="A source map did not complete isolated preparation",
            retryable=True, affected_count=1,
        )
        return True
    retryable_failure = False
    if result.status == "resolved":
        if result.supplemental_skipped:
            owner._add_completeness_issue(
                code="sourcemap_supplemental_sources_truncated",
                stage=PipelineStage.NORMALIZE.value,
                message="Supplemental source-map content exceeded its byte budget",
                affected_count=result.supplemental_skipped,
                details={"byte_cap": supplemental_limit, "retained_bytes": result.supplemental_bytes},
            )
        asset.has_sourcemap = True
        asset.sourcemap_url = result.url
        asset.sourcemap_content = None
        asset.sourcemap_hash = result.raw.map_digest[:16]
        owner._asset_bodies.maps[asset.id] = result.raw
        owner._sourcemaps[asset.content_hash] = result.snapshot
        owner._asset_bodies._remember_validated_snapshot(asset, result.snapshot)
        if result.diagnostics:
            owner._add_completeness_issue(
                code="sourcemap_mapping_truncated", stage=PipelineStage.NORMALIZE.value,
                message="A source map contained mappings beyond the decode budget",
                affected_count=1, details={"diagnostics": list(result.diagnostics)},
            )
        for reason in sorted({diagnostic.reason or "resolution_failed" for diagnostic in result.failures}):
            retryable = reason in {"client_unavailable", "fetch_error", "http_status"}
            failures = [diagnostic for diagnostic in result.failures
                        if (diagnostic.reason or "resolution_failed") == reason]
            owner._add_completeness_issue(
                code="sourcemap_provenance_resolution_failed", stage=PipelineStage.NORMALIZE.value,
                message=("A source map could not be resolved from every content "
                         f"provenance base ({reason})"),
                retryable=retryable, affected_count=len(failures),
                details={
                    "reason": reason,
                    "references": sorted({diagnostic.reference for diagnostic in failures
                                          if diagnostic.reference})[:8],
                },
            )
            retryable_failure = retryable_failure or retryable
    elif result.status == "failed":
        diagnostic = result.failures[0]
        reason = diagnostic.reason or "resolution_failed"
        retryable_failure = reason in {"client_unavailable", "fetch_error", "http_status"}
        details = {"reason": reason, "discovered": diagnostic.discovered}
        if diagnostic.reference:
            details["reference"] = diagnostic.reference
        if diagnostic.http_status is not None:
            details["http_status"] = diagnostic.http_status
        owner._add_completeness_issue(
            code="sourcemap_resolution_failed", stage=PipelineStage.NORMALIZE.value,
            message=f"A source map was discovered but could not be resolved ({reason})",
            retryable=retryable_failure, affected_count=1, details=details,
        )
    return retryable_failure
