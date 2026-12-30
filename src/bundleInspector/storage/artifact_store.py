"""
Artifact storage for JS files and ASTs.
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import io
import json
import os
import re
import stat
import struct
import threading
from collections.abc import Callable, Iterable, Iterator
from contextlib import closing, contextmanager
from dataclasses import dataclass
from functools import partial
from pathlib import Path
from typing import Any, cast

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from bundleInspector.core.source_limits import (
    CHUNKED_SOURCE_ARTIFACT_PLAINTEXT_BYTES_MAX,
    SOURCE_ARTIFACT_CHUNK_BYTES,
    SOURCE_ARTIFACT_PLAINTEXT_BYTES_MAX,
    AstStorageLimit,
)
from bundleInspector.reporter.redaction import redact_tree
from bundleInspector.storage.ast_json import ast_json_parts
from bundleInspector.storage.atomic import (
    AtomicCommitError,
    AtomicFileTransaction,
    AtomicReadLimitError,
    AtomicRepairCancelledError,
    AtomicRepairValidationError,
    UnsafePathError,
    _iter_existing_regular_bytes_bounded,
    _read_existing_regular_bytes_bounded,
    atomic_file_transaction,
    load_or_create_key,
    safe_regular_file_stat,
)
from bundleInspector.storage.identifiers import is_reparse_path
from bundleInspector.storage.models import JSAsset

# A content-addressable hash used as a path component must be plain lowercase hex, so a tampered
# checkpoint hash like "../../../etc/hosts" can never traverse outside the cache directory.
_SHA256_RE = re.compile(r"[0-9a-f]{64}\Z")
_DERIVED_HASH_RE = re.compile(r"[0-9a-f]{16}\Z")
# ``<sha256>.js`` holds one sealed envelope; ``<sha256>.jsk`` a chunked artifact (F-05 §8).
_JS_ARTIFACT_NAME_RE = re.compile(r"[0-9a-f]{64}\.jsk?\Z")
_AST_ARTIFACT_NAME_RE = re.compile(r"[0-9a-f]{64}_[0-9a-f]{16}\.json\Z")
_PARSE_CACHE_ARTIFACT_NAME_RE = re.compile(r"parse-v1-[0-9a-f]{64}\.pcache\Z")
_AST_NAMESPACE_NAME_RE = re.compile(
    r"(?:[0-9a-f]{64}_[0-9a-f]{16}\.json|parse-v1-[0-9a-f]{64}\.pcache)\Z"
)
_SOURCEMAP_ARTIFACT_NAME_RE = re.compile(r"[0-9a-f]{64}_[0-9a-f]{16}\.map\Z")
_META_ARTIFACT_NAME_RE = re.compile(r"[0-9a-f]{64}\.json\Z")
_SEALED_MAGIC = b"BIC1"
_SEALED_MIN_SIZE = len(_SEALED_MAGIC) + 12 + 16
_SEALED_OVERHEAD = _SEALED_MIN_SIZE
_MAX_EXACT_JS_BYTES = SOURCE_ARTIFACT_PLAINTEXT_BYTES_MAX
_MAX_LEGACY_ASSET_META_BYTES = 8 * 1024 * 1024
# Chunked JavaScript artifacts (F-05 §8): a body above `_MAX_EXACT_JS_BYTES` is sealed as
# ``BIK1 | total, chunk size, chunk count | sealed manifest | sealed chunk...``. The manifest holds
# the SHA-256 digest of every plaintext chunk; each sealed part is authenticated with the artifact
# name (its content hash), the header and its index, so no chunk can be moved, dropped, or reused.
_CHUNKED_SUFFIX = ".jsk"
_CHUNKED_MAGIC = b"BIK1"
_CHUNKED_HEADER = struct.Struct(">QII")
_CHUNKED_PREFIX_BYTES = len(_CHUNKED_MAGIC) + _CHUNKED_HEADER.size
_CHUNK_INDEX = struct.Struct(">I")
_NONCE_BYTES = 12
_TAG_BYTES = 16
_CHUNK_DIGEST_BYTES = 32
_MAX_CHUNKED_JS_BYTES = CHUNKED_SOURCE_ARTIFACT_PLAINTEXT_BYTES_MAX
_CHUNK_BYTES = SOURCE_ARTIFACT_CHUNK_BYTES


class ArtifactKeyUnavailableError(RuntimeError):
    """A missing key cannot be replaced while cache provenance is unverified."""

    def __init__(self) -> None:
        super().__init__(
            "artifact encryption key is missing beside unverified cache entries"
        )


class ArtifactPathAliasError(ValueError):
    """A portable artifact name aliases a canonical content-addressed path."""

    def __init__(self, path: Path) -> None:
        super().__init__(f"noncanonical artifact path aliases cache identity: {path.name}")
        self.path = path


class _ArtifactStoreCancellation(RuntimeError):
    """Carry an exact worker-originated cancellation through an asyncio Task."""

    def __init__(self, cancellation: asyncio.CancelledError) -> None:
        super().__init__("artifact store operation cancelled")
        self.cancellation = cancellation


def _safe_sha256(*hashes: str) -> bool:
    """True only if every value is an exact lowercase SHA-256 hex digest."""
    return all(isinstance(value, str) and _SHA256_RE.fullmatch(value) for value in hashes)


def _safe_derived_hash(*hashes: str) -> bool:
    """True only if every value is an exact lowercase 16-hex derived digest."""
    return all(isinstance(value, str) and _DERIVED_HASH_RE.fullmatch(value) for value in hashes)


def _valid_exact_js_request(content_hash: str, expected_size: int) -> bool:
    """Validate a content-addressed exact-read request before constructing its path."""
    return bool(
        _safe_sha256(content_hash)
        and not isinstance(expected_size, bool)
        and isinstance(expected_size, int)
        and 0 <= expected_size <= _MAX_EXACT_JS_BYTES
    )


def _plain_directory(
    path: Path,
    *,
    expected_parent: Path | None = None,
    create_parents: bool = False,
) -> Path:
    """Create and return a resolved directory without accepting links or junctions."""
    if is_reparse_path(path):
        raise ValueError(f"artifact storage directory links are not allowed: {path.name}")
    try:
        path.mkdir(parents=create_parents, exist_ok=True)
    except FileExistsError as exc:
        raise ValueError(f"artifact storage path is not a directory: {path.name}") from exc
    if is_reparse_path(path) or not path.is_dir():
        raise ValueError(f"artifact storage path is not a plain directory: {path.name}")
    resolved = path.resolve(strict=True)
    if expected_parent is not None and resolved.parent != expected_parent:
        raise ValueError(f"artifact storage directory escapes its parent: {path.name}")
    return resolved


@dataclass(frozen=True, slots=True)
class _ExistingDirectory:
    path: Path
    device: int
    inode: int

    def validate(self) -> None:
        metadata = os.lstat(self.path)
        reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
        if (
            stat.S_ISLNK(metadata.st_mode)
            or bool(getattr(metadata, "st_file_attributes", 0) & reparse_flag)
            or not stat.S_ISDIR(metadata.st_mode)
            or (metadata.st_dev, metadata.st_ino) != (self.device, self.inode)
        ):
            raise ValueError(f"artifact directory identity changed: {self.path.name}")


def _existing_plain_directory(
    path: Path,
    *,
    expected_parent: Path | None = None,
) -> _ExistingDirectory:
    """Resolve one existing directory without creating or following a reparse path."""
    metadata = os.lstat(path)
    reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
    if (
        stat.S_ISLNK(metadata.st_mode)
        or bool(getattr(metadata, "st_file_attributes", 0) & reparse_flag)
        or not stat.S_ISDIR(metadata.st_mode)
    ):
        raise ValueError(f"artifact path is not an existing plain directory: {path.name}")
    resolved = path.resolve(strict=True)
    if expected_parent is not None and resolved.parent != expected_parent:
        raise ValueError(f"artifact directory escapes its parent: {path.name}")
    return _ExistingDirectory(
        path=resolved,
        device=metadata.st_dev,
        inode=metadata.st_ino,
    )


def _validate_js_payload(path: Path, payload: bytes) -> None:
    expected_hash = path.stem
    if len(expected_hash) != 64 or hashlib.sha256(payload).hexdigest() != expected_hash:
        raise ValueError(f"JS cache content hash mismatch: {path.name}")


def _open_exact_js(
    cipher: AESGCM,
    path: Path,
    payload: bytes,
    *,
    expected_size: int,
) -> bytes:
    """Authenticate and validate one exact-size sealed JavaScript artifact."""
    envelope_size = _SEALED_OVERHEAD + expected_size
    if len(payload) != envelope_size or not payload.startswith(_SEALED_MAGIC):
        raise ValueError(f"invalid sealed artifact envelope: {path.name}")
    nonce_start = len(_SEALED_MAGIC)
    nonce = payload[nonce_start:nonce_start + 12]
    ciphertext = payload[nonce_start + 12:]
    content = cipher.decrypt(nonce, ciphertext, path.name.encode())
    if len(content) != expected_size:
        raise ValueError(f"JS cache plaintext size mismatch: {path.name}")
    _validate_js_payload(path, content)
    return content


def _valid_stored_js_request(content_hash: str, expected_size: int) -> bool:
    """`_valid_exact_js_request` for a store that also holds chunked artifacts."""
    return bool(
        _safe_sha256(content_hash)
        and not isinstance(expected_size, bool)
        and isinstance(expected_size, int)
        and 0 <= expected_size <= _MAX_CHUNKED_JS_BYTES
    )


def _chunk_count(total: int, chunk_bytes: int) -> int:
    return -(-total // chunk_bytes)


def _chunked_envelope_size(total: int, chunk_bytes: int) -> int:
    """The exact file size of a chunked artifact of ``total`` plaintext bytes."""
    count = _chunk_count(total, chunk_bytes)
    return (
        _CHUNKED_PREFIX_BYTES
        + _NONCE_BYTES + count * _CHUNK_DIGEST_BYTES + _TAG_BYTES
        + count * (_NONCE_BYTES + _TAG_BYTES)
        + total
    )


def _chunked_aad(path: Path, prefix: bytes, part: bytes) -> bytes:
    return path.name.encode() + b"\x00" + prefix + part


def _seal_chunked_js(cipher: AESGCM, path: Path, content: bytes) -> Iterator[bytes]:
    """The sealed parts of one chunked artifact, sealing one chunk at a time."""
    total = len(content)
    chunk_bytes = _CHUNK_BYTES
    count = _chunk_count(total, chunk_bytes)
    prefix = _CHUNKED_MAGIC + _CHUNKED_HEADER.pack(total, chunk_bytes, count)
    view = memoryview(content)
    digests = b"".join(
        hashlib.sha256(view[offset:offset + chunk_bytes]).digest()
        for offset in range(0, total, chunk_bytes)
    )
    nonce = os.urandom(_NONCE_BYTES)
    yield prefix + nonce + cipher.encrypt(nonce, digests, _chunked_aad(path, prefix, b"manifest"))
    for index, offset in enumerate(range(0, total, chunk_bytes)):
        nonce = os.urandom(_NONCE_BYTES)
        aad = _chunked_aad(path, prefix, b"chunk" + _CHUNK_INDEX.pack(index))
        yield nonce
        # Ciphertext and tag, as `_open_sealed_part` reads them.
        yield cipher.encrypt(nonce, view[offset:offset + chunk_bytes], aad)


class _ExactPieceReader:
    """Exact-length reads over the bounded pieces of one file."""

    def __init__(self, pieces: Iterable[bytes]) -> None:
        self._pieces = iter(pieces)
        self._pending = b""

    def stream(self, size: int, path: Path) -> Iterator[bytes]:
        """The next ``size`` bytes, in the file's own pieces."""
        remaining = size
        while remaining:
            if not self._pending:
                piece = next(self._pieces, None)
                if not piece:
                    raise ValueError(f"truncated chunked artifact: {path.name}")
                self._pending = piece
            part = self._pending[:remaining]
            self._pending = self._pending[len(part):]
            remaining -= len(part)
            yield part

    def read(self, size: int, path: Path) -> bytes:
        return b"".join(self.stream(size, path))

    def finish(self, path: Path) -> None:
        """Require the end of the file (exhausting the pieces verifies the file's identity)."""
        if self._pending or next(self._pieces, None) is not None:
            raise ValueError(f"chunked artifact has trailing bytes: {path.name}")


def _open_sealed_part(
    key: bytes, reader: _ExactPieceReader, path: Path, size: int, aad: bytes,
) -> Iterator[bytes]:
    """Decrypt one sealed part (``nonce | ciphertext | tag``) of ``size`` plaintext bytes.

    Decrypts piece by piece, so a chunk is never held whole; the tag is verified when the part is
    exhausted, and a consumer discards everything it received if that raises ``InvalidTag``.
    """
    nonce = reader.read(_NONCE_BYTES, path)
    decryptor = Cipher(algorithms.AES(key), modes.GCM(nonce)).decryptor()
    decryptor.authenticate_additional_data(aad)
    for part in reader.stream(size, path):
        yield decryptor.update(part)
    decryptor.finalize_with_tag(reader.read(_TAG_BYTES, path))


def _open_chunked_js(
    key: bytes,
    path: Path,
    pieces: Iterable[bytes],
    *,
    expected_size: int | None,
    output: io.BytesIO | None,
) -> None:
    """Authenticate one chunked artifact, writing its plaintext to ``output`` when given.

    Every part is authenticated, every chunk is checked against the manifest's digest, and the
    whole plaintext against the content hash the file is named by; ``output`` holds bytes that
    are used only when all of that succeeds. It is sized once, so assembling holds the plaintext
    once plus one file piece.
    """
    reader = _ExactPieceReader(pieces)
    prefix = reader.read(_CHUNKED_PREFIX_BYTES, path)
    total, chunk_bytes, count = _CHUNKED_HEADER.unpack(prefix[len(_CHUNKED_MAGIC):])
    if (
        not prefix.startswith(_CHUNKED_MAGIC)
        or not _MAX_EXACT_JS_BYTES < total <= _MAX_CHUNKED_JS_BYTES
        or chunk_bytes != _CHUNK_BYTES
        or count != _chunk_count(total, chunk_bytes)
        or (expected_size is not None and total != expected_size)
    ):
        raise ValueError(f"invalid chunked artifact envelope: {path.name}")
    digests = b"".join(_open_sealed_part(
        key, reader, path, count * _CHUNK_DIGEST_BYTES, _chunked_aad(path, prefix, b"manifest"),
    ))
    if output is not None:
        output.seek(total - 1)
        output.write(b"\x00")
        output.seek(0)
    whole = hashlib.sha256()
    for index in range(count):
        size = min(chunk_bytes, total - index * chunk_bytes)
        chunk = hashlib.sha256()
        for plaintext in _open_sealed_part(
            key, reader, path, size, _chunked_aad(path, prefix, b"chunk" + _CHUNK_INDEX.pack(index)),
        ):
            chunk.update(plaintext)
            whole.update(plaintext)
            if output is not None:
                output.write(plaintext)
        digest = digests[index * _CHUNK_DIGEST_BYTES:(index + 1) * _CHUNK_DIGEST_BYTES]
        if not hmac.compare_digest(chunk.digest(), digest):
            raise ValueError(f"chunked artifact chunk digest mismatch: {path.name}")
    reader.finish(path)
    if not hmac.compare_digest(whole.hexdigest(), path.stem):
        raise ValueError(f"JS cache content hash mismatch: {path.name}")


def _assemble_chunked_js(
    key: bytes, path: Path, pieces: Iterable[bytes], *, expected_size: int | None,
) -> bytes:
    with io.BytesIO() as output:
        _open_chunked_js(key, path, pieces, expected_size=expected_size, output=output)
        return output.getvalue()


def _chunked_read_limit(expected_size: int | None) -> int:
    """The largest file a chunked read admits: exact when the size is known."""
    return _chunked_envelope_size(
        _MAX_CHUNKED_JS_BYTES if expected_size is None else expected_size, _CHUNK_BYTES,
    )


async def _settled_store_work(function: Callable[[], bool]) -> bool:
    """Run blocking store work in a thread; a cancelled caller first waits for it to finish, so
    no write that still holds the generation lease is abandoned."""
    work = asyncio.ensure_future(asyncio.to_thread(function))
    try:
        return await asyncio.shield(work)
    except asyncio.CancelledError:
        while not work.done():
            try:
                await asyncio.shield(work)
            except asyncio.CancelledError:
                continue
            except Exception:
                break
        if not work.cancelled():
            work.exception()
        raise


def _decode_validated_ast(path: Path, payload: bytes) -> dict[str, Any]:
    content_hash, separator, ast_hash = path.stem.rpartition("_")
    if (
        not separator
        or len(ast_hash) != 16
        or not _safe_sha256(content_hash)
        or not _safe_derived_hash(ast_hash)
    ):
        raise ValueError(f"invalid AST cache filename: {path.name}")
    try:
        decoded = json.loads(payload.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as exc:
        raise ValueError(f"invalid AST cache payload: {path.name}") from exc
    if not isinstance(decoded, dict):
        raise ValueError("stored AST is not an object")
    try:
        canonical = json.dumps(
            decoded,
            separators=(",", ":"),
            sort_keys=True,
        ).encode("utf-8")
    except RecursionError as exc:
        raise ValueError(f"invalid AST cache payload: {path.name}") from exc
    if hashlib.sha256(canonical).hexdigest()[:16] != ast_hash:
        raise ValueError(f"AST cache content hash mismatch: {path.name}")
    return cast(dict[str, Any], decoded)


def _validate_sourcemap_payload(path: Path, payload: bytes) -> None:
    js_hash, separator, sm_hash = path.stem.rpartition("_")
    if (
        not separator
        or len(sm_hash) != 16
        or not _safe_sha256(js_hash)
        or not _safe_derived_hash(sm_hash)
        or hashlib.sha256(payload).hexdigest()[:16] != sm_hash
    ):
        raise ValueError(f"source map cache content hash mismatch: {path.name}")


class ExistingArtifactReader:
    """Read sealed JS from one existing store without creating or migrating cache state."""

    def __init__(self, base_path: Path, *, storage_root: Path | None = None) -> None:
        directories: list[_ExistingDirectory] = []
        if storage_root is not None:
            root = _existing_plain_directory(storage_root)
            job = _existing_plain_directory(base_path.parent, expected_parent=root.path)
            base = _existing_plain_directory(base_path, expected_parent=job.path)
            directories.extend((root, job, base))
        else:
            base = _existing_plain_directory(base_path)
            directories.append(base)
        js = _existing_plain_directory(base.path / "js", expected_parent=base.path)
        directories.append(js)

        self.base_path = base.path
        self._js_path = js.path
        self._directories = tuple(directories)
        self._key_path = self.base_path / ".artifact-key"
        key_stat = safe_regular_file_stat(self._key_path)
        key = self._read_bounded_sync(self._key_path, max_bytes=32)
        if len(key) != 32:
            raise ValueError("invalid artifact encryption key")
        self._key = key
        self._key_identity = self._key_stat_identity(key_stat)
        self._cipher = AESGCM(key)
        self.validate_generation()

    @staticmethod
    def _key_stat_identity(metadata: os.stat_result) -> tuple[int, int, int, int]:
        return metadata.st_dev, metadata.st_ino, metadata.st_size, metadata.st_mtime_ns

    def validate_generation(self) -> None:
        """Recheck the pinned existing key and directories without provisioning state.

        This detects replacement around a strict read; it is not a cross-process
        lease. Consumers call it before and after exact reads and before reusing
        any cached body. The reader never adopts a replacement key generation.
        """
        self._validate_directories(self._directories)
        before = safe_regular_file_stat(self._key_path)
        key = self._read_bounded_sync(self._key_path, max_bytes=32)
        after = safe_regular_file_stat(self._key_path)
        if (
            self._key_stat_identity(before) != self._key_identity
            or self._key_stat_identity(after) != self._key_identity
            or len(key) != 32
            or not hmac.compare_digest(key, self._key)
        ):
            raise ValueError("artifact encryption key generation changed")
        self._validate_directories(self._directories)

    @staticmethod
    def _validate_directories(directories: tuple[_ExistingDirectory, ...]) -> None:
        for directory in directories:
            directory.validate()

    def _read_bounded_sync(
        self,
        path: Path,
        *,
        max_bytes: int,
        extra_directories: tuple[_ExistingDirectory, ...] = (),
    ) -> bytes:
        directories = self._directories + extra_directories
        self._validate_directories(directories)
        payload = _read_existing_regular_bytes_bounded(path, max_bytes=max_bytes)
        self._validate_directories(directories)
        return payload

    async def _read_bounded(
        self,
        path: Path,
        *,
        max_bytes: int,
        extra_directories: tuple[_ExistingDirectory, ...] = (),
    ) -> bytes:
        return await asyncio.to_thread(
            partial(
                self._read_bounded_sync,
                path,
                max_bytes=max_bytes,
                extra_directories=extra_directories,
            )
        )

    def _open_exact(self, path: Path, payload: bytes, *, expected_size: int) -> bytes:
        return _open_exact_js(
            self._cipher,
            path,
            payload,
            expected_size=expected_size,
        )

    def _read_js_exact_sync(self, file_path: Path, *, expected_size: int) -> bytes:
        """Read ``<hash>.js`` exactly; a body above the single-envelope bound is the chunked
        ``<hash>.jsk`` sibling (F-05 §8), read the same way from the existing store."""
        if expected_size > _MAX_EXACT_JS_BYTES:
            return self._read_chunked_exact_sync(
                file_path.with_suffix(_CHUNKED_SUFFIX), expected_size=expected_size,
            )
        envelope_size = _SEALED_OVERHEAD + expected_size
        payload = self._read_bounded_sync(file_path, max_bytes=envelope_size)
        return self._open_exact(file_path, payload, expected_size=expected_size)

    def _read_chunked_exact_sync(self, file_path: Path, *, expected_size: int) -> bytes:
        if not _MAX_EXACT_JS_BYTES < expected_size <= _MAX_CHUNKED_JS_BYTES:
            raise ValueError(f"invalid chunked artifact size: {file_path.name}")
        self._validate_directories(self._directories)
        pieces = _iter_existing_regular_bytes_bounded(
            file_path, max_bytes=_chunked_read_limit(expected_size),
        )
        with closing(pieces):
            content = _assemble_chunked_js(
                self._key, file_path, pieces, expected_size=expected_size,
            )
        self._validate_directories(self._directories)
        return content

    async def get_js_exact(self, content_hash: str, expected_size: int) -> bytes | None:
        """Read one exact sealed JS entry under its authenticated plaintext-size bound."""
        if not _valid_exact_js_request(content_hash, expected_size):
            return None
        file_path = self._js_path / f"{content_hash}.js"
        try:
            return await asyncio.to_thread(
                partial(
                    self._read_js_exact_sync,
                    file_path,
                    expected_size=expected_size,
                )
            )
        except FileNotFoundError:
            return None

    async def get_js(self, content_hash: str) -> bytes | None:
        """Compatibility read bounded by the existing sealed envelope's admitted size."""
        if not _safe_sha256(content_hash):
            return None
        file_path = self._js_path / f"{content_hash}.js"
        try:
            metadata = await asyncio.to_thread(safe_regular_file_stat, file_path)
        except FileNotFoundError:
            return None
        expected_size = metadata.st_size - _SEALED_OVERHEAD
        if not 0 <= expected_size <= _MAX_EXACT_JS_BYTES:
            raise AtomicReadLimitError(file_path, max_bytes=_MAX_EXACT_JS_BYTES)
        return await self.get_js_exact(content_hash, expected_size)

    async def get_asset_meta(self, content_hash: str) -> JSAsset | None:
        """Compatibility-only bounded metadata read; exact privileged reads do not call it."""
        if not _safe_sha256(content_hash):
            return None
        meta = _existing_plain_directory(
            self.base_path / "meta",
            expected_parent=self.base_path,
        )
        file_path = meta.path / f"{content_hash}.json"
        try:
            payload = await self._read_bounded(
                file_path,
                max_bytes=_MAX_LEGACY_ASSET_META_BYTES,
                extra_directories=(meta,),
            )
        except FileNotFoundError:
            return None
        asset = JSAsset.model_validate_json(payload)
        if (
            asset.content_hash != content_hash
            or (
                asset.normalized_hash is not None
                and not _safe_sha256(asset.normalized_hash)
            )
        ):
            raise ValueError(f"asset metadata identity mismatch: {file_path.name}")
        return asset


def _case_alias(target: Path) -> str | None:
    """The name of a file beside or in place of *target* that differs only in its case."""
    folded = target.name.casefold()
    if os.name == "nt":
        # A folder holds one such name, and Windows opens its file for every spelling. Asking for
        # that name costs the same in a folder of any size. (A folder made case-sensitive by hand
        # keeps both files apart, and *target* names its own.)
        try:
            stored = os.path.basename(os.path.realpath(target, strict=True))
        except FileNotFoundError:
            return None
        return stored if stored != target.name and stored.casefold() == folded else None
    return next((
        name for name in os.listdir(target.parent) if name != target.name and name.casefold() == folded
    ), None)


class ArtifactStore:
    """
    Store for JS artifacts (files, ASTs, source maps).

    Uses content-addressable storage based on SHA-256 hashes.
    """

    def __init__(self, base_path: Path, *, prepared: bool = False):
        """Open the store in ``base_path``; see `attach` for ``prepared``."""
        self.base_path = _plain_directory(base_path, create_parents=True)
        self._js_path = _plain_directory(self.base_path / "js", expected_parent=self.base_path)
        self._ast_path = _plain_directory(self.base_path / "ast", expected_parent=self.base_path)
        self._sourcemap_path = _plain_directory(
            self.base_path / "sourcemap",
            expected_parent=self.base_path,
        )
        self._meta_path = _plain_directory(self.base_path / "meta", expected_parent=self.base_path)
        self._key_path = self.base_path / ".artifact-key"

        with self._generation_lease(read_only_fallback=True) as transaction:
            if not prepared:
                self._validate_portable_artifact_names()
            self._key = self._load_or_create_key(transaction)
            self._cipher = AESGCM(self._key)
            if not prepared:
                self._migrate_plaintext_cache(transaction)

    @classmethod
    def attach(cls, base_path: Path) -> ArtifactStore:
        """Open a store that this run has open already, in a worker process or a second place.

        Opening it checked the names and sealed the old entries of all artifacts, which reads the
        whole cache. Each read and write still validates its own artifact.
        """
        return cls(base_path, prepared=True)

    @contextmanager
    def _generation_lease(
        self,
        *,
        read_only_fallback: bool = False,
    ) -> Iterator[AtomicFileTransaction]:
        """Hold the artifact-key generation lock across one coherent operation."""
        with atomic_file_transaction(
            self._key_path,
            read_only_fallback=read_only_fallback,
            additional_directories=(
                self._js_path,
                self._ast_path,
                self._sourcemap_path,
                self._meta_path,
            ),
        ) as transaction:
            yield transaction

    def _cache_kinds(
        self,
    ) -> tuple[
        tuple[Path, set[str], Callable[[Path, bytes], object], int],
        ...,
    ]:
        return (
            (
                self._js_path,
                {".js"},
                _validate_js_payload,
                _MAX_EXACT_JS_BYTES,
            ),
            (
                self._ast_path,
                {".json"},
                _decode_validated_ast,
                _MAX_EXACT_JS_BYTES,
            ),
            (
                self._sourcemap_path,
                {".map"},
                _validate_sourcemap_payload,
                _MAX_EXACT_JS_BYTES,
            ),
        )

    def _artifact_name_kinds(
        self,
    ) -> tuple[tuple[Path, re.Pattern[str]], ...]:
        return (
            (self._js_path, _JS_ARTIFACT_NAME_RE),
            (self._ast_path, _AST_NAMESPACE_NAME_RE),
            (self._sourcemap_path, _SOURCEMAP_ARTIFACT_NAME_RE),
            (self._meta_path, _META_ARTIFACT_NAME_RE),
        )

    @staticmethod
    def _cache_candidates(directory: Path, suffixes: set[str]) -> Iterator[Path]:
        return (path for path in directory.iterdir() if path.suffix in suffixes)

    def _validate_portable_artifact_names(self) -> None:
        for directory, canonical_name in self._artifact_name_kinds():
            for path in directory.iterdir():
                if (
                    canonical_name.fullmatch(path.name.casefold())
                    and not canonical_name.fullmatch(path.name)
                ):
                    raise ArtifactPathAliasError(path)

    def _validate_target_alias(
        self, target: Path, *, max_directory_entries: int | None = None,
    ) -> None:
        for directory, canonical_name in self._artifact_name_kinds():
            if target.parent != directory:
                continue
            if not canonical_name.fullmatch(target.name):
                raise ValueError(f"noncanonical internal artifact path: {target.name}")
            if max_directory_entries is None:
                alias = _case_alias(target)
                if alias is not None:
                    raise ArtifactPathAliasError(directory / alias)
                return
            target_name = target.name.casefold()
            with os.scandir(directory) as entries:
                for index, entry in enumerate(entries):
                    if index >= max_directory_entries:
                        raise ValueError("artifact directory enumeration exceeds limit")
                    if entry.name != target.name and entry.name.casefold() == target_name:
                        raise ArtifactPathAliasError(directory / entry.name)
            return
        raise ValueError("artifact target is outside the configured cache directories")

    def _validate_plaintext_cache_before_key_creation(self) -> None:
        # Parse results have no legacy plaintext form. Never create a new generation
        # beside any protected-cache candidate whose provenance cannot be checked.
        if any(path.suffix.casefold() == ".pcache" for path in self._ast_path.iterdir()):
            raise ArtifactKeyUnavailableError()
        # Chunked JS artifacts have no legacy plaintext form either.
        if any(path.suffix.casefold() == _CHUNKED_SUFFIX for path in self._js_path.iterdir()):
            raise ArtifactKeyUnavailableError()
        for directory, suffixes, validator, plaintext_limit in self._cache_kinds():
            for path in self._cache_candidates(directory, suffixes):
                try:
                    payload = _read_existing_regular_bytes_bounded(
                        path,
                        max_bytes=plaintext_limit,
                    )
                except FileNotFoundError:
                    continue
                except (OSError, ValueError):
                    raise ArtifactKeyUnavailableError() from None
                try:
                    validator(path, payload)
                except ValueError:
                    raise ArtifactKeyUnavailableError() from None

    def _load_or_create_key(self, transaction: AtomicFileTransaction) -> bytes:
        try:
            return load_or_create_key(
                self._key_path,
                before_create=self._validate_plaintext_cache_before_key_creation,
                transaction=transaction,
            )
        except ValueError as exc:
            raise ValueError("invalid artifact encryption key") from exc

    def _validate_current_key(self, transaction: AtomicFileTransaction) -> None:
        try:
            current_key = transaction.read_bytes(self._key_path, max_bytes=32)
        except (FileNotFoundError, AtomicReadLimitError):
            raise ArtifactKeyUnavailableError() from None
        if len(current_key) != len(self._key) or not hmac.compare_digest(
            current_key,
            self._key,
        ):
            raise ArtifactKeyUnavailableError()

    def _read_current_generation(self, path: Path, *, max_bytes: int) -> bytes:
        with self._generation_lease(read_only_fallback=True) as transaction:
            self._validate_target_alias(path)
            self._validate_current_key(transaction)
            return transaction.read_bytes(path, max_bytes=max_bytes)

    def _write_current_generation(self, path: Path, payload: bytes) -> None:
        with self._generation_lease() as transaction:
            self._validate_target_alias(path)
            self._validate_current_key(transaction)
            transaction.write_bytes(path, payload)

    def _seal(self, path: Path, payload: bytes) -> bytes:
        nonce = os.urandom(12)
        return _SEALED_MAGIC + nonce + self._cipher.encrypt(nonce, payload, path.name.encode())

    def _open(self, path: Path, payload: bytes) -> bytes:
        if not payload.startswith(_SEALED_MAGIC) or len(payload) < _SEALED_MIN_SIZE:
            raise ValueError(f"unsealed artifact cache entry: {path.name}")
        nonce_start = len(_SEALED_MAGIC)
        nonce = payload[nonce_start:nonce_start + 12]
        ciphertext = payload[nonce_start + 12:]
        return self._cipher.decrypt(nonce, ciphertext, path.name.encode())

    def _migrate_plaintext_cache(self, transaction: AtomicFileTransaction) -> None:
        """Seal legacy cache entries before the store can expose or reuse them."""
        for directory, suffixes, validator, plaintext_limit in self._cache_kinds():
            for path in self._cache_candidates(directory, suffixes):
                try:
                    payload = transaction.read_bytes(
                        path,
                        max_bytes=plaintext_limit + _SEALED_OVERHEAD,
                    )
                    replacement: bytes | None
                    if (
                        payload.startswith(_SEALED_MAGIC)
                        and len(payload) >= _SEALED_MIN_SIZE
                    ):
                        try:
                            opened = self._open(path, payload)
                        except InvalidTag:
                            if len(payload) > plaintext_limit:
                                raise ValueError(
                                    "legacy artifact exceeds migration limit"
                                ) from None
                            validator(path, payload)
                            replacement = self._seal(path, payload)
                        else:
                            if len(opened) > plaintext_limit:
                                raise ValueError("sealed artifact exceeds migration limit")
                            validator(path, opened)
                            replacement = None
                    else:
                        if len(payload) > plaintext_limit:
                            raise ValueError("legacy artifact exceeds migration limit")
                        validator(path, payload)
                        replacement = self._seal(path, payload)
                    if replacement is not None:
                        transaction.write_bytes(path, replacement)
                except FileNotFoundError:
                    # A cooperative cleanup may evict an entry found by iterdir().
                    continue
                except AtomicCommitError:
                    raise
                except (UnsafePathError, AtomicReadLimitError, InvalidTag, ValueError):
                    # One unreadable or invalid entry remains inaccessible without blocking
                    # unrelated cache work. Migration commit failures still fail startup.
                    continue

    def _store_js_sync(
        self,
        file_path: Path,
        sealed: bytes,
        validate_existing: Callable[[bytes], None],
        *,
        cancellation_requested: threading.Event,
    ) -> bool:
        if cancellation_requested.is_set():
            raise AtomicRepairCancelledError(
                "content-addressed artifact repair cancelled before mutation"
            )
        with self._generation_lease() as transaction:
            self._validate_target_alias(file_path)
            self._validate_current_key(transaction)
            return transaction.create_or_refresh_repair_bytes(
                file_path,
                sealed,
                validate_existing,
                cancellation_requested=cancellation_requested,
            )

    async def store_js(
        self,
        content: bytes,
        url: str,
    ) -> tuple[str, bool]:
        """
        Store JS content.

        Args:
            content: JS file content
            url: Original URL

        Returns:
            (content_hash, is_new)

        A body above the 64 MiB single-envelope limit is stored as a chunked artifact, up to
        the 1 GiB chunked storage limit (F-05 §8).
        """
        if len(content) > _MAX_EXACT_JS_BYTES:
            if len(content) > _MAX_CHUNKED_JS_BYTES:
                raise ValueError("JS artifact plaintext exceeds the 1 GiB chunked storage limit")
            content_hash = hashlib.sha256(content).hexdigest()
            chunked_path = self._js_path / f"{content_hash}{_CHUNKED_SUFFIX}"
            is_new = await _settled_store_work(
                partial(self._store_chunked_js_sync, chunked_path, content),
            )
            return content_hash, is_new
        content_hash = hashlib.sha256(content).hexdigest()
        file_path = self._js_path / f"{content_hash}.js"

        sealed = self._seal(file_path, content)

        def validate_existing(payload: bytes) -> None:
            try:
                opened = self._open(file_path, payload)
                _validate_js_payload(file_path, opened)
            except asyncio.CancelledError as exc:
                raise _ArtifactStoreCancellation(exc) from None
            except (InvalidTag, ValueError) as exc:
                raise AtomicRepairValidationError(
                    f"invalid content-addressed artifact: {file_path.name}"
                ) from exc

        cancellation_requested = threading.Event()
        repair_task = asyncio.create_task(
            asyncio.to_thread(
                self._store_js_sync,
                file_path,
                sealed,
                validate_existing,
                cancellation_requested=cancellation_requested,
            )
        )
        try:
            is_new = await asyncio.shield(repair_task)
        except _ArtifactStoreCancellation as cancellation:
            raise cancellation.cancellation from None
        except asyncio.CancelledError as cancellation:
            cancellation_requested.set()
            while True:
                try:
                    is_new = await asyncio.shield(repair_task)
                    break
                except AtomicRepairCancelledError:
                    raise cancellation from None
                except _ArtifactStoreCancellation:
                    raise cancellation from None
                except asyncio.CancelledError:
                    if repair_task.done():
                        raise cancellation from None
                    cancellation_requested.set()

        return content_hash, is_new

    def _store_chunked_js_sync(self, file_path: Path, content: bytes) -> bool:
        """Create, refresh, or repair one chunked artifact; True only when it was missing.

        An existing artifact that authenticates against ``content`` is kept (and marked recently
        used); one that does not is replaced. Sealing proceeds one chunk at a time.
        """
        with self._generation_lease() as transaction:
            self._validate_target_alias(file_path)
            self._validate_current_key(transaction)
            pieces = transaction.iter_bytes(
                file_path, max_bytes=_chunked_read_limit(len(content)),
            )
            try:
                with closing(pieces):
                    _open_chunked_js(
                        self._key, file_path, pieces, expected_size=len(content), output=None,
                    )
            except FileNotFoundError:
                transaction.write_chunks(
                    file_path, _seal_chunked_js(self._cipher, file_path, content),
                )
                return True
            except (InvalidTag, ValueError):
                transaction.write_chunks(
                    file_path, _seal_chunked_js(self._cipher, file_path, content),
                )
                return False
            transaction.refresh(file_path)
            return False

    def _read_chunked_js_sync(self, file_path: Path, *, expected_size: int | None) -> bytes:
        """Authenticate and assemble one chunked artifact of the current key generation."""
        with self._generation_lease(read_only_fallback=True) as transaction:
            self._validate_target_alias(file_path)
            self._validate_current_key(transaction)
            pieces = transaction.iter_bytes(file_path, max_bytes=_chunked_read_limit(expected_size))
            with closing(pieces):
                return _assemble_chunked_js(
                    self._key, file_path, pieces, expected_size=expected_size,
                )

    def _validate_chunked_js_sync(self, file_path: Path) -> None:
        """Authenticate one chunked artifact without assembling its plaintext."""
        with self._generation_lease(read_only_fallback=True) as transaction:
            self._validate_target_alias(file_path)
            self._validate_current_key(transaction)
            pieces = transaction.iter_bytes(file_path, max_bytes=_chunked_read_limit(None))
            with closing(pieces):
                _open_chunked_js(self._key, file_path, pieces, expected_size=None, output=None)

    def _read_js_exact_sync(self, file_path: Path, *, expected_size: int) -> bytes:
        if expected_size > _MAX_EXACT_JS_BYTES:
            # F-05 §8: the body is the chunked ``<hash>.jsk`` sibling.
            return self._read_chunked_js_sync(
                file_path.with_suffix(_CHUNKED_SUFFIX), expected_size=expected_size,
            )
        envelope_size = _SEALED_OVERHEAD + expected_size
        payload = self._read_current_generation(
            file_path,
            max_bytes=envelope_size,
        )
        return _open_exact_js(
            self._cipher,
            file_path,
            payload,
            expected_size=expected_size,
        )

    def get_js_exact_sync(self, content_hash: str, expected_size: int) -> bytes | None:
        """Read one exact sealed JS entry from an existing background operation."""
        if not _valid_stored_js_request(content_hash, expected_size):
            return None
        file_path = self._js_path / f"{content_hash}.js"
        try:
            return self._read_js_exact_sync(file_path, expected_size=expected_size)
        except FileNotFoundError:
            return None

    async def get_js_exact(self, content_hash: str, expected_size: int) -> bytes | None:
        """Read one sealed JS entry under its exact authenticated plaintext-size bound."""
        return await asyncio.to_thread(self.get_js_exact_sync, content_hash, expected_size)

    async def get_js(self, content_hash: str) -> bytes | None:
        """Get JS content by hash."""
        if not _safe_sha256(content_hash):
            return None
        file_path = self._js_path / f"{content_hash}.js"

        try:
            payload = await asyncio.to_thread(
                self._read_current_generation,
                file_path,
                max_bytes=_MAX_EXACT_JS_BYTES + _SEALED_OVERHEAD,
            )
        except FileNotFoundError:
            try:
                return await asyncio.to_thread(
                    partial(
                        self._read_chunked_js_sync,
                        file_path.with_suffix(_CHUNKED_SUFFIX),
                        expected_size=None,
                    )
                )
            except FileNotFoundError:
                return None
        content = self._open(file_path, payload)
        _validate_js_payload(file_path, content)
        return content

    async def store_ast(
        self,
        ast: dict,
        content_hash: str,
    ) -> str:
        """
        Store parsed AST.

        Args:
            ast: AST dictionary
            content_hash: Hash of original JS

        Returns:
            AST hash
        """
        if not _safe_sha256(content_hash):
            raise ValueError("unsafe content_hash for AST storage path")
        def encode() -> bytes:
            with io.BytesIO() as output:
                for part in ast_json_parts(ast):
                    # ensure_ascii=True, so the character count is the byte count.
                    if output.tell() + len(part) > _MAX_EXACT_JS_BYTES:
                        raise AstStorageLimit("AST artifact plaintext exceeds the 64 MiB storage limit")
                    output.write(part.encode("ascii"))
                return output.getvalue()

        ast_payload = await asyncio.to_thread(encode)
        ast_hash = hashlib.sha256(ast_payload).hexdigest()[:16]

        file_path = self._ast_path / f"{content_hash}_{ast_hash}.json"

        await asyncio.to_thread(
            self._write_current_generation,
            file_path,
            self._seal(file_path, ast_payload),
        )

        return ast_hash

    async def get_ast(
        self,
        content_hash: str,
        ast_hash: str,
    ) -> dict | None:
        """Get AST by hash."""
        if not _safe_sha256(content_hash) or not _safe_derived_hash(ast_hash):
            return None
        file_path = self._ast_path / f"{content_hash}_{ast_hash}.json"

        try:
            payload = await asyncio.to_thread(
                self._read_current_generation,
                file_path,
                max_bytes=_MAX_EXACT_JS_BYTES + _SEALED_OVERHEAD,
            )
        except FileNotFoundError:
            return None
        content = self._open(file_path, payload)
        return _decode_validated_ast(file_path, content)

    async def store_sourcemap(
        self,
        content: bytes,
        js_hash: str,
    ) -> str:
        """Store source map."""
        if not _safe_sha256(js_hash):
            raise ValueError("unsafe js_hash for sourcemap storage path")
        if len(content) > _MAX_EXACT_JS_BYTES:
            raise ValueError(
                "source map artifact plaintext exceeds the 64 MiB storage limit"
            )
        sm_hash = hashlib.sha256(content).hexdigest()[:16]
        file_path = self._sourcemap_path / f"{js_hash}_{sm_hash}.map"

        await asyncio.to_thread(
            self._write_current_generation,
            file_path,
            self._seal(file_path, content),
        )

        return sm_hash

    async def get_sourcemap(
        self,
        js_hash: str,
        sm_hash: str,
    ) -> bytes | None:
        """Get source map content by JS hash and source map hash."""
        if not _safe_sha256(js_hash) or not _safe_derived_hash(sm_hash):
            return None
        file_path = self._sourcemap_path / f"{js_hash}_{sm_hash}.map"

        try:
            payload = await asyncio.to_thread(
                self._read_current_generation,
                file_path,
                max_bytes=_MAX_EXACT_JS_BYTES + _SEALED_OVERHEAD,
            )
        except FileNotFoundError:
            return None
        content = self._open(file_path, payload)
        _validate_sourcemap_payload(file_path, content)
        return content

    def _read_sourcemap_exact_sync(self, file_path: Path, *, expected_size: int) -> bytes:
        envelope_size = _SEALED_OVERHEAD + expected_size
        payload = self._read_current_generation(file_path, max_bytes=envelope_size)
        if len(payload) != envelope_size:
            raise ValueError("source map cache envelope size mismatch")
        content = self._open(file_path, payload)
        if len(content) != expected_size:
            raise ValueError("source map cache plaintext size mismatch")
        _validate_sourcemap_payload(file_path, content)
        return content

    async def get_sourcemap_exact(
        self, js_hash: str, sm_hash: str, expected_size: int,
    ) -> bytes | None:
        """Authenticate a source map without reading beyond its admitted size."""
        if not (
            _valid_exact_js_request(js_hash, expected_size)
            and _safe_derived_hash(sm_hash)
        ):
            return None
        file_path = self._sourcemap_path / f"{js_hash}_{sm_hash}.map"
        try:
            return await asyncio.to_thread(
                partial(self._read_sourcemap_exact_sync, file_path, expected_size=expected_size)
            )
        except FileNotFoundError:
            return None

    async def store_asset_meta(self, asset: JSAsset) -> None:
        """Store asset metadata."""
        if not asset.content_hash:
            asset.compute_hash()
        if not _safe_sha256(asset.content_hash):
            raise ValueError("asset metadata content_hash must be a lowercase SHA-256 digest")

        current_hash = hashlib.sha256(asset.content).hexdigest()
        if asset.normalized_hash is None:
            if current_hash != asset.content_hash:
                raise ValueError("asset metadata content_hash does not match content")
        else:
            if not _safe_sha256(asset.normalized_hash):
                raise ValueError("asset metadata normalized_hash must be a lowercase SHA-256 digest")
            if current_hash != asset.normalized_hash:
                raise ValueError("asset metadata normalized_hash does not match content")
            if asset.normalized_hash != asset.content_hash and not self.has_js(asset.content_hash):
                raise ValueError("asset metadata original content_hash has no valid JS cache entry")

        file_path = self._meta_path / f"{asset.content_hash}.json"

        # Don't include raw content in metadata
        data = redact_tree(
            asset.model_dump(mode="json", exclude={"content", "sourcemap_content"}),
        )
        payload = json.dumps(data, indent=2).encode("utf-8")
        if len(payload) > _MAX_LEGACY_ASSET_META_BYTES:
            raise ValueError("asset metadata JSON exceeds the 8 MiB storage limit")
        await asyncio.to_thread(
            self._write_current_generation,
            file_path,
            payload,
        )

    async def get_asset_meta(self, content_hash: str) -> JSAsset | None:
        """Get asset metadata."""
        if not _safe_sha256(content_hash):
            return None
        file_path = self._meta_path / f"{content_hash}.json"

        try:
            payload = await asyncio.to_thread(
                self._read_current_generation,
                file_path,
                max_bytes=_MAX_LEGACY_ASSET_META_BYTES,
            )
        except FileNotFoundError:
            return None
        return JSAsset.model_validate_json(payload)

    def has_js(self, content_hash: str) -> bool:
        """Return a locked point-in-time check that a valid JS cache entry exists."""
        if not _safe_sha256(content_hash):
            return False
        file_path = self._js_path / f"{content_hash}.js"
        try:
            payload = self._read_current_generation(
                file_path,
                max_bytes=_MAX_EXACT_JS_BYTES + _SEALED_OVERHEAD,
            )
            content = self._open(file_path, payload)
            _validate_js_payload(file_path, content)
        except ArtifactPathAliasError:
            raise
        except FileNotFoundError:
            return self._has_chunked_js(file_path.with_suffix(_CHUNKED_SUFFIX))
        except (UnsafePathError, InvalidTag, ValueError):
            return False
        return True

    def _has_chunked_js(self, file_path: Path) -> bool:
        try:
            self._validate_chunked_js_sync(file_path)
        except ArtifactPathAliasError:
            raise
        except (FileNotFoundError, UnsafePathError, InvalidTag, ValueError):
            return False
        return True

    async def cleanup(self, max_age_days: int = 7) -> int:
        """
        Clean up old artifacts.

        Args:
            max_age_days: Max age in days

        Returns:
            Number of files deleted
        """
        import time

        now = time.time()
        max_age = max_age_days * 24 * 60 * 60
        return await asyncio.to_thread(self._cleanup_sync, now, max_age)

    def _cleanup_sync(self, now: float, max_age: float) -> int:
        deleted = 0
        payload_suffixes = {
            self._js_path: {".js", _CHUNKED_SUFFIX},
            self._ast_path: {".json"},
            self._sourcemap_path: {".map"},
            self._meta_path: {".json"},
        }
        with self._generation_lease() as transaction:
            self._validate_portable_artifact_names()
            self._validate_current_key(transaction)
            for path, suffixes in payload_suffixes.items():
                for file in path.iterdir():
                    if file.is_file() and file.suffix in suffixes:
                        try:
                            was_deleted = transaction.unlink_if(
                                file,
                                lambda current: now - current.st_mtime > max_age,
                            )
                        except UnsafePathError:
                            continue
                        deleted += int(was_deleted)
        return deleted
