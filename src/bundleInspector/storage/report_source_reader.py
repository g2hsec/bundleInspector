"""Private, report-bound access to already persisted normalized source bodies.

This working context is never part of a Report or a storage format. Explicit
source references distinguish evicted bodies from malformed inline content.
"""

from __future__ import annotations

import errno
import hashlib
from collections.abc import Iterable, Iterator, Mapping
from copy import deepcopy
from dataclasses import dataclass
from typing import Any, cast

from bundleInspector.storage.artifact_store import ArtifactStore, ExistingArtifactReader
from bundleInspector.storage.atomic import AtomicCommitError, UnsafePathError
from bundleInspector.storage.models import JSAsset, Report
from bundleInspector.storage.source_reference import SourceReference, SourceUnavailable


@dataclass(frozen=True)
class _AssetSource:
    metadata: dict[str, Any]
    source_hash: str
    size: int
    inline: bytes | None


def _metadata(asset: JSAsset) -> dict[str, Any]:
    return deepcopy(asset.model_dump(exclude={"content", "sourcemap_content"}))


class ReportSourceReader(Mapping[str, bytes]):
    """Exact internal reader with at most one cached stored body.

    Construct after report finalization. Binding is by values, so the trusted
    storage snapshot can use it without retaining the caller's model graph.
    Supplied references may describe pre-projection local assets; every final
    asset still binds independently to its current metadata and source identity.
    """

    __slots__ = (
        "_report_id", "_job_id", "_store", "_assets", "_indices", "_cache", "_read_failure_count",
        "_strict_existing",
    )

    def __init__(
        self,
        report: Report,
        artifact_store: ArtifactStore | ExistingArtifactReader,
        *,
        source_references: Iterable[SourceReference] = (),
    ) -> None:
        if type(report) is not Report or type(artifact_store) not in (ArtifactStore, ExistingArtifactReader):
            raise TypeError("report source reader requires core report and artifact store")
        self._strict_existing = type(artifact_store) is ExistingArtifactReader
        self._read_failure_count = 0
        supplied = tuple(source_references)
        if self._strict_existing and len(supplied) != len(report.assets):
            raise self._unavailable()
        references: set[tuple[str, str | None, int]] = set()
        for reference in supplied:
            if type(reference) is not SourceReference:
                raise self._unavailable()
            try:
                reference.__post_init__()
            except SourceUnavailable:
                raise self._unavailable() from None
            references.add((reference.content_hash, reference.normalized_hash, reference.size))
        assets = []
        indices: dict[str, int] = {}
        for index, asset in enumerate(report.assets):
            if type(asset) is not JSAsset or type(asset.content) is not bytes:
                raise self._unavailable()
            source_hash = asset.normalized_hash or asset.content_hash
            identity = (asset.content_hash, asset.normalized_hash, asset.size)
            if self._strict_existing and (
                asset.content != b"" or asset.sourcemap_content is not None
                or type(asset.size) is not int
                or (asset.id, *identity) != (
                    supplied[index].asset_id, supplied[index].content_hash,
                    supplied[index].normalized_hash, supplied[index].size,
                )
            ):
                raise self._unavailable()
            stored = asset.content == b"" and identity in references
            assets.append(_AssetSource(
                _metadata(asset), source_hash, asset.size, None if stored else asset.content,
            ))
            indices.setdefault(source_hash, index)
        self._report_id = report.id
        self._job_id = report.job_id
        self._store = artifact_store
        self._assets = tuple(assets)
        self._indices = indices
        self._cache: tuple[str, bytes] | None = None

    @property
    def read_failure_count(self) -> int:
        """Count unavailable reads without retaining source details or errors."""
        return self._read_failure_count

    def _unavailable(self) -> SourceUnavailable | UnsafePathError:
        self._read_failure_count += 1
        if self._strict_existing:
            return UnsafePathError(errno.EIO, "existing_report_source_unavailable")
        return SourceUnavailable()

    def matches_report(self, report: Report) -> bool:
        if (
            type(report) is not Report
            or (report.id, report.job_id) != (self._report_id, self._job_id)
            or len(report.assets) != len(self._assets)
        ):
            if self._strict_existing:
                raise self._unavailable()
            return False
        matched = all(
            type(asset) is JSAsset
            and type(asset.content) is bytes
            and (not self._strict_existing or asset.sourcemap_content is None)
            and _metadata(asset) == source.metadata
            and asset.content == (b"" if source.inline is None else source.inline)
            for asset, source in zip(report.assets, self._assets, strict=True)
        )
        if not matched and self._strict_existing:
            raise self._unavailable()
        return matched

    def clear_cache(self) -> None:
        self._cache = None

    def _validate_existing_generation(self) -> None:
        if not self._strict_existing:
            return
        try:
            cast(ExistingArtifactReader, self._store).validate_generation()
        except MemoryError:
            self.clear_cache()
            raise
        except Exception:
            self.clear_cache()
            raise self._unavailable() from None

    def validate_sources(self) -> None:
        """Re-read every bound source without retaining any body after validation.

        Publication callers run this before sanitization and again at their
        canonical commit boundary. Duplicate aliases remain independently
        checked; only one already verified body can be cached at a time.
        """
        self.clear_cache()
        try:
            self._validate_existing_generation()
            for index in range(len(self._assets)):
                self.content_for_asset(index)
            self._validate_existing_generation()
        finally:
            self.clear_cache()

    def content_for_asset(self, index: int) -> bytes:
        source = self._assets[index]
        self._validate_existing_generation()
        content = source.inline
        if content is None:
            if self._cache is not None and self._cache[0] == source.source_hash:
                content = self._cache[1]
                if len(content) == source.size:
                    return content
                self.clear_cache()
                raise self._unavailable()
            else:
                # Drop the old stored body before decrypting the next one.
                self.clear_cache()
                try:
                    if self._strict_existing:
                        content = self._store._read_js_exact_sync(
                            self._store._js_path / f"{source.source_hash}.js",
                            expected_size=source.size,
                        )
                    else:
                        content = cast(ArtifactStore, self._store).get_js_exact_sync(source.source_hash, source.size)
                except MemoryError:
                    raise
                except (AtomicCommitError, UnsafePathError):
                    if self._strict_existing:
                        raise self._unavailable() from None
                    raise
                except Exception:
                    raise self._unavailable() from None
                self._validate_existing_generation()
        if (
            type(content) is not bytes
            or len(content) != source.size
            or hashlib.sha256(content).hexdigest() != source.source_hash
        ):
            self.clear_cache()
            raise self._unavailable()
        if source.inline is None:
            self._cache = (source.source_hash, content)
        return content

    def __getitem__(self, content_hash: str) -> bytes:
        return self.content_for_asset(self._indices[content_hash])

    def __iter__(self) -> Iterator[str]:
        return iter(self._indices)

    def __contains__(self, content_hash: object) -> bool:
        return content_hash in self._indices

    def __len__(self) -> int:
        return len(self._indices)


def existing_report_source_reader(
    report: Report,
    artifact_reader: ExistingArtifactReader,
    *,
    source_references: Iterable[SourceReference],
) -> ReportSourceReader:
    """Bind a body-free terminal report to exact, existing authenticated sources.

    The caller authenticates the terminal snapshot and constructs the existing
    reader for that job's artifact directory. References must cover every asset
    in order, including aliases. Build this after any report identity changes.
    No source registration or reader construction grants redaction authority.
    """
    if type(artifact_reader) is not ExistingArtifactReader:
        raise TypeError("existing source adapter requires the native existing artifact reader")
    reader = ReportSourceReader(report, artifact_reader, source_references=source_references)
    reader.validate_sources()
    return reader
