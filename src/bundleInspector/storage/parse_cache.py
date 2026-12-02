"""Optional authenticated ParseResult reuse within an existing artifact generation.

This cache owns only exact ``ast/parse-v1-<digest>.pcache`` entries. Its flat JSON
graph retains dictionary order, tuples and shared containers; unsupported values
or cycles bypass reuse. No pickle, source text logging, key or directory is added.
"""

from __future__ import annotations

import hashlib
import json
import math
import os
import re
import threading
from collections.abc import Iterator, Mapping
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass, fields
from pathlib import Path
from types import MappingProxyType
from typing import Any, BinaryIO, TypedDict, TypeGuard, cast

from cryptography.exceptions import InvalidTag

from bundleInspector.core.performance_metrics import record_counter_observation
from bundleInspector.parser.js_parser import ParseResult
from bundleInspector.storage.artifact_store import (
    _PARSE_CACHE_ARTIFACT_NAME_RE,
    _SEALED_OVERHEAD,
    ArtifactKeyUnavailableError,
    ArtifactStore,
)
from bundleInspector.storage.atomic import (
    AtomicFileTransaction,
    _lock_file,
    _open_lock_with_fallback,
    _verify_lock_identity,
    safe_regular_file_stat,
)

_HASH = re.compile(r"[0-9a-f]{64}\Z")
_RESULT_FIELDS = tuple(field.name for field in fields(ParseResult))
_MAX_DIRECTORY_ENTRIES = 131_072
_MAX_EVICTION_CHECKS = 1_024
_BUILD_LEASE_SHARDS = 64
_BUILD_LEASE_STATE = threading.local()
_CACHE_ERRORS = (OSError, ValueError, TypeError, OverflowError, RecursionError,
                 InvalidTag, ArtifactKeyUnavailableError)


class _ParseResultFields(TypedDict):
    success: bool
    ast: dict[str, Any] | None
    errors: list[str]
    partial: bool
    parser_used: str
    completeness: str
    capability_gaps: tuple[str, ...]
    truncation_reasons: tuple[str, ...]


def _scalar(value: object) -> TypeGuard[str | bool | int | float | None]:
    return (
        value is None or type(value) in (str, bool)
        or (type(value) is int and value.bit_length() <= 13_000)
        or (type(value) is float and math.isfinite(value))
    )


def _identity_mapping(value: Mapping, *, budget: bool) -> Mapping:
    if not isinstance(value, Mapping) or len(value) > 256:
        raise ValueError("invalid parse cache identity mapping")
    copied = {}
    for key, item in value.items():
        if type(key) is not str or not 0 < len(key) <= 256:
            raise ValueError("invalid parse cache identity key")
        if budget:
            if type(item) is not int or not 0 <= item <= 2**63 - 1:
                raise ValueError("invalid parse cache budget")
        elif not _scalar(item) or (type(item) is str and len(item) > 4096):
            raise ValueError("invalid parse cache option")
        copied[key] = item
    return MappingProxyType(dict(sorted(copied.items())))


@dataclass(frozen=True, slots=True)
class ParseCacheIdentity:
    raw_source_sha256: str
    normalized_source_sha256: str
    parsed_source_sha256: str
    language: str
    parser_backend: str
    parser_version: str
    parser_options: Mapping[str, Any]
    normalization_revision: str
    coordinate_revision: str
    engine_fingerprint: str
    budgets: Mapping[str, int]

    def __post_init__(self) -> None:
        for name in (
            "raw_source_sha256", "normalized_source_sha256", "parsed_source_sha256",
            "engine_fingerprint",
        ):
            value = getattr(self, name)
            if type(value) is not str or _HASH.fullmatch(value) is None:
                raise ValueError("invalid parse cache identity digest")
        for name in (
            "language", "parser_backend", "parser_version", "normalization_revision",
            "coordinate_revision",
        ):
            value = getattr(self, name)
            if type(value) is not str or not 0 < len(value) <= 256:
                raise ValueError("invalid parse cache identity revision")
        object.__setattr__(self, "parser_options", _identity_mapping(self.parser_options, budget=False))
        object.__setattr__(self, "budgets", _identity_mapping(self.budgets, budget=True))
        if len(self.canonical_bytes()) > 128 * 1024:
            raise ValueError("parse cache identity exceeds limit")

    def document(self) -> dict[str, Any]:
        return {
            field.name: dict(value) if isinstance(value, Mapping) else value
            for field in fields(self)
            for value in (getattr(self, field.name),)
        }

    def canonical_bytes(self) -> bytes:
        return json.dumps(
            self.document(), sort_keys=True, separators=(",", ":"), allow_nan=False,
        ).encode("ascii")

    @property
    def digest(self) -> str:
        return hashlib.sha256(self.canonical_bytes()).hexdigest()


def _result_valid(result: object) -> TypeGuard[ParseResult]:
    return (
        type(result) is ParseResult and set(vars(result)) == set(_RESULT_FIELDS)
        and type(result.success) is bool and type(result.partial) is bool
        and (result.ast is None or type(result.ast) is dict)
        and type(result.errors) is list and all(type(v) is str for v in result.errors)
        and type(result.parser_used) is str and type(result.completeness) is str
        and result.completeness in {"complete", "partial", "failed"}
        and type(result.capability_gaps) is tuple
        and all(type(v) is str for v in result.capability_gaps)
        and type(result.truncation_reasons) is tuple
        and all(type(v) is str for v in result.truncation_reasons)
    )


def _string_cost(value: str) -> int:
    # Exact ensure_ascii JSON size without allocating a potentially huge escaped string.
    return 2 + sum(
        2 if char in '\\"\b\f\n\r\t' else
        1 if 32 <= ord(char) < 127 else
        6 if ord(char) <= 0xFFFF else 12
        for char in value
    )


def _encode_graph(
    result: ParseResult, *, max_nodes: int, max_bytes: int,
    references: list | None = None,
) -> list:
    if not _result_valid(result):
        raise ValueError("unsupported parse result")
    nodes: list = []
    pending: list = []
    identities: dict[int, int] = {}
    work = 0
    string_bytes = 0

    def token(value: object) -> object:
        nonlocal work, string_bytes
        work += 1
        if work > max_nodes:
            raise ValueError("parse cache graph work limit")
        if _scalar(value):
            if type(value) is str:
                if len(value) > max_bytes:
                    raise ValueError("parse cache string limit")
                string_bytes += _string_cost(value)
                if string_bytes > max_bytes:
                    raise ValueError("parse cache string budget")
            return value
        if type(value) not in (dict, list, tuple, ParseResult):
            raise ValueError("unsupported parse cache value")
        identity = id(value)
        if identity not in identities:
            identities[identity] = len(nodes)
            nodes.append(None)
            pending.append(value)
        return ["ref", identities[identity]]

    token(result)
    index = 0
    while index < len(pending):
        value = pending[index]
        if type(value) is dict:
            entries = []
            for key, item in value.items():
                if type(key) is not str:
                    raise ValueError("unsupported parse cache dictionary key")
                token(key)
                entries.append([key, token(item)])
            nodes[index] = ["dict", entries]
        elif type(value) is ParseResult:
            if index != 0:
                raise ValueError("nested parse result")
            nodes[index] = ["result", [token(getattr(value, name)) for name in _RESULT_FIELDS]]
        else:
            nodes[index] = ["tuple" if type(value) is tuple else "list", [token(v) for v in value]]
        index += 1
    if references is not None:
        # The private IR adapter resolves graph ordinals into this call's AST.
        # References never enter the serialized document or outlive its caller.
        references.extend(pending)
    return nodes


def _graph_order(nodes: list, *, max_nodes: int, max_depth: int) -> list[int]:
    """Validate the complete graph and return children before parents, without recursion."""
    if type(nodes) is not list or not 0 < len(nodes) <= max_nodes:
        raise ValueError("invalid parse cache graph")
    children: list[list[int]] = []
    work = 1
    for index, node in enumerate(nodes):
        if type(node) is not list or len(node) != 2 or type(node[1]) is not list:
            raise ValueError("invalid parse cache node")
        kind, entries = node
        if kind not in ("result", "dict", "list", "tuple") or (kind == "result") != (index == 0):
            raise ValueError("invalid parse cache node type")
        if kind == "result" and len(entries) != len(_RESULT_FIELDS):
            raise ValueError("invalid parse cache result fields")
        refs = []
        keys = set()
        for entry in entries:
            if kind == "dict":
                if type(entry) is not list or len(entry) != 2 or type(entry[0]) is not str:
                    raise ValueError("invalid parse cache dictionary")
                if entry[0] in keys:
                    raise ValueError("duplicate parse cache dictionary key")
                keys.add(entry[0])
                work += 1
                entry = entry[1]
            work += 1
            if work > max_nodes:
                raise ValueError("parse cache graph work limit")
            if _scalar(entry):
                continue
            if (
                type(entry) is not list or len(entry) != 2 or entry[0] != "ref"
                or type(entry[1]) is not int or not 0 <= entry[1] < len(nodes)
            ):
                raise ValueError("invalid parse cache reference")
            refs.append(entry[1])
        children.append(refs)

    states = [0] * len(nodes)
    heights = [0] * len(nodes)
    order = []
    stack = [(0, False)]
    while stack:
        index, exiting = stack.pop()
        if exiting:
            heights[index] = 1 + max((heights[child] for child in children[index]), default=0)
            if heights[index] > max_depth:
                raise ValueError("parse cache graph depth limit")
            states[index] = 2
            order.append(index)
        elif states[index] == 1:
            raise ValueError("cyclic parse cache graph")
        elif states[index] == 0:
            states[index] = 1
            stack.append((index, True))
            stack.extend((child, False) for child in reversed(children[index]))
    if len(order) != len(nodes):
        raise ValueError("unreachable parse cache graph node")
    return order


def _decode_graph(nodes: list, *, max_nodes: int, max_depth: int) -> ParseResult:
    order = _graph_order(nodes, max_nodes=max_nodes, max_depth=max_depth)
    values: list = [None] * len(nodes)

    def value(token: object) -> object:
        return values[token[1]] if type(token) is list else token

    for index in order:
        kind, entries = nodes[index]
        if kind == "dict":
            values[index] = {key: value(token) for key, token in entries}
        elif kind == "result":
            # The closed field layout is checked by _graph_order; field values
            # are checked by _result_valid before the result leaves this decoder.
            record = cast(_ParseResultFields, dict(zip(_RESULT_FIELDS, map(value, entries), strict=True)))
            values[index] = ParseResult(**record)
        else:
            converted = [value(token) for token in entries]
            values[index] = tuple(converted) if kind == "tuple" else converted
    result = values[0]
    if not _result_valid(result):
        raise ValueError("invalid cached parse result")
    return result


def _unique_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate parse cache JSON key")
        result[key] = value
    return result


def _bounded_json(document: object, limit: int) -> bytes:
    output = bytearray()
    encoder = json.JSONEncoder(separators=(",", ":"), allow_nan=False)
    for text in encoder.iterencode(document):
        chunk = text.encode("ascii")
        if len(output) + len(chunk) > limit:
            raise ValueError("parse cache entry limit")
        output.extend(chunk)
    return bytes(output)


def _fingerprint(metadata: os.stat_result) -> tuple[int, int, int, int]:
    return metadata.st_dev, metadata.st_ino, metadata.st_size, metadata.st_mtime_ns


def _observe(*, component: str = "protected_parse_cache.cache", **changes: int) -> None:
    values = dict.fromkeys(("hits", "misses", "bypasses", "reuses", "evictions"), 0)
    values.update(changes)
    record_counter_observation(component, **values)


def _observation_component(identity: ParseCacheIdentity) -> str:
    if type(identity) is ParseCacheIdentity:
        if identity.parser_backend == "bundleinspector-ir-facts-v1":
            return "protected_ir_cache.cache"
        if identity.parser_backend == "bundleinspector-static-facts-v1":
            return "protected_static_cache.cache"
    return "protected_parse_cache.cache"


class ProtectedParseCache:
    """Bounded optional cache; every failed validation leaves native parsing available."""

    def __init__(
        self, store: ArtifactStore, *, max_entry_bytes: int = 16 * 1024 * 1024,
        max_nodes: int = 250_000, max_depth: int = 512,
        quota_bytes: int = 256 * 1024 * 1024, max_entries: int = 512,
    ) -> None:
        if not isinstance(store, ArtifactStore):
            raise ValueError("parse cache requires an existing artifact store")
        for value, ceiling in (
            (max_entry_bytes, 64 * 1024 * 1024), (max_nodes, 1_000_000),
            (max_depth, 1024), (quota_bytes, 8192 * 1024 * 1024), (max_entries, 65_536),
        ):
            if type(value) is not int or not 0 < value <= ceiling:
                raise ValueError("invalid parse cache limit")
        self.store = store
        self.max_entry_bytes = max_entry_bytes
        self.max_nodes = max_nodes
        self.max_depth = max_depth
        self.quota_bytes = quota_bytes
        self.max_entries = max_entries

    def _path(self, identity: ParseCacheIdentity) -> Path:
        if type(identity) is not ParseCacheIdentity:
            raise ValueError("invalid parse cache identity")
        return self.store._ast_path / f"parse-v1-{identity.digest}.pcache"

    def _decode(self, path: Path, sealed: bytes) -> ParseResult:
        payload = self.store._open(path, sealed)
        if len(payload) > self.max_entry_bytes:
            raise ValueError("parse cache entry limit")
        decoded = json.loads(payload.decode("ascii"), object_pairs_hook=_unique_object)
        if type(decoded) is not dict or set(decoded) != {"version", "identity", "nodes"}:
            raise ValueError("invalid parse cache document")
        if type(decoded["version"]) is not int or decoded["version"] != 1:
            raise ValueError("unsupported parse cache version")
        if type(decoded["identity"]) is not dict:
            raise ValueError("invalid parse cache identity")
        identity = ParseCacheIdentity(**decoded["identity"])
        if self._path(identity) != path:
            raise ValueError("parse cache identity mismatch")
        return _decode_graph(decoded["nodes"], max_nodes=self.max_nodes, max_depth=self.max_depth)

    def get(self, identity: ParseCacheIdentity) -> ParseResult | None:
        return self._get(identity, observe_miss=True)

    def _get(self, identity: ParseCacheIdentity, *, observe_miss: bool) -> ParseResult | None:
        component = _observation_component(identity)
        try:
            path = self._path(identity)
            with self.store._generation_lease(read_only_fallback=True) as transaction:
                self.store._validate_target_alias(path, max_directory_entries=_MAX_DIRECTORY_ENTRIES)
                self.store._validate_current_key(transaction)
                sealed = transaction.read_bytes(
                    path, max_bytes=self.max_entry_bytes + _SEALED_OVERHEAD,
                )
            result = self._decode(path, sealed)
        except _CACHE_ERRORS:
            if observe_miss:
                _observe(component=component, misses=1)
            return None
        # The runtime records reuse only after its preferred-backend admission check.
        _observe(component=component, hits=1)
        return result

    def _build_lease_path(self, identity: ParseCacheIdentity) -> Path:
        # Separate from atomic transaction sidecars: the generation lease must
        # remain available while a parser or IR builder owns this build lease.
        return self._entry_build_lease_path(self._path(identity))

    def _entry_build_lease_path(self, path: Path) -> Path:
        if _PARSE_CACHE_ARTIFACT_NAME_RE.fullmatch(path.name) is None:
            raise ValueError("invalid parse cache entry name")
        digest = path.name.removeprefix("parse-v1-").removesuffix(".pcache")
        shard = int(digest[:4], 16) % _BUILD_LEASE_SHARDS
        return self.store._ast_path / f".bundleinspector-build-lease-{shard:02x}"

    def _open_build_lease_handle(self, path: Path) -> BinaryIO:
        # Called under the generation lock, before either blocking build
        # acquisition or nonblocking eviction acquisition.
        for index, candidate in enumerate(self.store._ast_path.iterdir()):
            if index >= _MAX_DIRECTORY_ENTRIES:
                raise ValueError("build lease directory enumeration exceeds limit")
            if candidate.name != path.name and candidate.name.casefold() == path.name:
                raise ValueError("noncanonical build lease alias")
        handle = _open_lock_with_fallback(path, read_only_fallback=True)
        try:
            if safe_regular_file_stat(path).st_size != 0:
                raise ValueError("nonempty build lease sidecar")
        except BaseException:
            handle.close()
            raise
        return handle

    @contextmanager
    def build_lease(self, identity: ParseCacheIdentity) -> Iterator[ParseResult | None]:
        """Coalesce cold work, then authenticate a second read under ownership.

        At most 64 empty sidecars exist; hash collisions serialize only those
        builds. They are neither artifacts nor quota entries and are never
        unlinked, which avoids split ownership between existing waiters. OS
        handle close (including worker termination) releases the lease. Waiting
        stays inside the isolated worker's existing work/cancellation deadline.
        """
        component = _observation_component(identity)
        handle = None
        active = getattr(_BUILD_LEASE_STATE, "active", False)
        cached = None
        try:
            try:
                if active:
                    raise ValueError("nested parse cache build lease")
                _BUILD_LEASE_STATE.active = True
                path = self._build_lease_path(identity)
                # Provision only exact empty names in the existing generation.
                # The generation lock is released BEFORE waiting for ownership.
                with self.store._generation_lease(read_only_fallback=True) as transaction:
                    self.store._validate_current_key(transaction)
                    handle = self._open_build_lease_handle(path)
                _lock_file(handle)
                _verify_lock_identity(path, handle.fileno())
                # The first public get already counted the cold miss. A waiter
                # that finds completed work still records its authenticated hit.
                cached = self._get(identity, observe_miss=False)
            except MemoryError:
                raise
            except Exception:
                _observe(component=component, bypasses=1)
            yield cached
        finally:
            try:
                if handle is not None:
                    # Closing releases OS ownership even after native failure;
                    # an explicit unlock error cannot mask that native failure.
                    handle.close()
            except OSError:
                _observe(component=component, bypasses=1)
            finally:
                _BUILD_LEASE_STATE.active = active

    def _admit(
        self, transaction: AtomicFileTransaction, target: Path, size: int, *,
        component: str = "protected_parse_cache.cache",
    ) -> bool:
        """Count all candidates, evict only authenticated exact entries, under one lock."""
        entries = []
        used = 0
        for index, path in enumerate(self.store._ast_path.iterdir()):
            if index >= _MAX_DIRECTORY_ENTRIES:
                return False
            if path.suffix.casefold() != ".pcache":
                continue
            metadata = safe_regular_file_stat(path)
            used += metadata.st_size
            entries.append((metadata.st_mtime_ns, path.name, path, metadata))
        count = len(entries)
        record_counter_observation("protected_cache.inventory", entries=count)
        if used + size <= self.quota_bytes and count + 1 <= self.max_entries:
            return True
        with ExitStack() as leases:
            selected = []
            checked = 0
            shards = {}
            for _, _, path, metadata in sorted(entries):
                if path == target or _PARSE_CACHE_ARTIFACT_NAME_RE.fullmatch(path.name) is None:
                    continue
                checked += 1
                if checked > _MAX_EVICTION_CHECKS:
                    break
                try:
                    sealed = transaction.read_bytes(
                        path, max_bytes=self.max_entry_bytes + _SEALED_OVERHEAD,
                    )
                    self._decode(path, sealed)
                    lease_path = self._entry_build_lease_path(path)
                    if lease_path not in shards:
                        shards[lease_path] = False
                        handle = self._open_build_lease_handle(lease_path)
                        try:
                            # Never wait for an owner that may need this generation
                            # lock to publish. Hold free shards through the unlink.
                            _lock_file(handle, blocking=False)
                            _verify_lock_identity(lease_path, handle.fileno())
                        except BaseException:
                            handle.close()
                            raise
                        leases.enter_context(handle)
                        shards[lease_path] = True
                    if not shards[lease_path]:
                        continue
                    if _fingerprint(safe_regular_file_stat(path)) != _fingerprint(metadata):
                        continue
                except _CACHE_ERRORS:
                    continue
                selected.append((path, metadata))
                used -= metadata.st_size
                count -= 1
                if used + size <= self.quota_bytes and count + 1 <= self.max_entries:
                    break
            if used + size > self.quota_bytes or count + 1 > self.max_entries:
                return False
            for path, metadata in selected:
                def same_entry(
                    current: os.stat_result,
                    expected: tuple[int, int, int, int] = _fingerprint(metadata),
                ) -> bool:
                    return _fingerprint(current) == expected

                if not transaction.unlink_if(path, same_entry):
                    return False
                _observe(component=component, evictions=1)
            return True

    def put(self, identity: ParseCacheIdentity, result: ParseResult) -> bool:
        component = _observation_component(identity)
        try:
            path = self._path(identity)
            nodes = _encode_graph(result, max_nodes=self.max_nodes, max_bytes=self.max_entry_bytes)
            _graph_order(nodes, max_nodes=self.max_nodes, max_depth=self.max_depth)
            payload = _bounded_json(
                {"version": 1, "identity": identity.document(), "nodes": nodes}, self.max_entry_bytes,
            )
            sealed = self.store._seal(path, payload)
            if len(sealed) > self.quota_bytes:
                _observe(component=component, bypasses=1)
                return False
            with self.store._generation_lease() as transaction:
                self.store._validate_target_alias(path, max_directory_entries=_MAX_DIRECTORY_ENTRIES)
                self.store._validate_current_key(transaction)
                try:
                    existing = transaction.read_bytes(
                        path, max_bytes=self.max_entry_bytes + _SEALED_OVERHEAD,
                    )
                except FileNotFoundError:
                    pass
                else:
                    self._decode(path, existing)
                    return True
                if not self._admit(transaction, path, len(sealed), component=component):
                    _observe(component=component, bypasses=1)
                    return False
                transaction.write_bytes(path, sealed)
            return True
        except _CACHE_ERRORS:
            _observe(component=component, bypasses=1)
            return False
