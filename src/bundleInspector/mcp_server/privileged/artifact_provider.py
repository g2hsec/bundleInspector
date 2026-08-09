"""Existing-only artifact access for privileged source disclosure."""

from __future__ import annotations

import asyncio
from pathlib import Path

from cryptography.exceptions import InvalidTag

from bundleInspector.reporter.redaction import _SecretReplacementIndex
from bundleInspector.storage import source_redaction_authority as authority_module
from bundleInspector.storage.artifact_store import ExistingArtifactReader
from bundleInspector.storage.finding_store import load_existing_report_head_key
from bundleInspector.storage.identifiers import is_portable_component
from bundleInspector.storage.models import Report
from bundleInspector.storage.source_redaction_authority import (
    RecoveredSourceRedactionContext,
)

__all__ = ["JobArtifactGateway"]

# Missing, malformed, oversized, unsafe, and cryptographically invalid artifacts share one
# unavailable surface. Cancellation and other control-flow exceptions deliberately propagate.
_STORE_READ_ERRORS = (OSError, ValueError, InvalidTag)


class JobArtifactGateway:
    """Read source from an authorized job without initializing or migrating its store."""

    def __init__(self, *, cache_dir: Path, raw_keys: tuple[str, ...]) -> None:
        self._cache_dir = cache_dir
        self._raw_keys = tuple(raw_keys)
        self._authorized_raw_keys = frozenset(
            raw_key for raw_key in raw_keys if is_portable_component(raw_key)
        )
        self._readers: dict[str, ExistingArtifactReader | None] = {}

    def _reader(self, raw_key: str) -> ExistingArtifactReader | None:
        if raw_key not in self._authorized_raw_keys:
            return None
        if raw_key not in self._readers:
            artifacts = self._cache_dir / raw_key / "artifacts"
            try:
                self._readers[raw_key] = ExistingArtifactReader(
                    artifacts,
                    storage_root=self._cache_dir,
                )
            except _STORE_READ_ERRORS:
                self._readers[raw_key] = None
        return self._readers[raw_key]

    async def resolve_authenticated_slice_hash(
        self,
        raw_key: str,
        normalized_hash: str,
        expected_size: int,
    ) -> str | None:
        """Validate an authenticated report mapping against one exact job artifact."""
        content = await self.get_source_bytes_for_job(
            raw_key,
            normalized_hash,
            expected_size,
        )
        return normalized_hash if content is not None else None

    async def get_source_bytes_for_job(
        self,
        raw_key: str,
        content_hash: str,
        expected_size: int,
    ) -> bytes | None:
        """Return one exact-job artifact under its authenticated plaintext-size bound."""
        reader = self._reader(raw_key)
        if reader is None:
            return None
        try:
            return await reader.get_js_exact(content_hash, expected_size)
        except _STORE_READ_ERRORS:
            return None

    async def recover_source_redaction_index(
        self,
        raw_key: str,
        report: Report,
    ) -> _SecretReplacementIndex | None:
        """Compatibility projection of the complete persisted redaction context."""
        context = await self.recover_source_redaction_context(raw_key, report)
        return (
            context.replacements
            if type(context) is RecoveredSourceRedactionContext
            else None
        )

    async def recover_source_redaction_context(
        self,
        raw_key: str,
        report: Report,
    ) -> RecoveredSourceRedactionContext | None:
        """Recover raw-free persisted redaction context through exact-job source reads."""
        if (
            raw_key not in self._authorized_raw_keys
            or report.job_id != raw_key
            or report.source_redaction_authority is None
            or self._reader(raw_key) is None
        ):
            return None
        try:
            report_head_key = await asyncio.to_thread(
                load_existing_report_head_key,
                self._cache_dir / raw_key,
            )
        except _STORE_READ_ERRORS:
            return None
        if report_head_key is None:
            return None

        async def read_content(content_hash: str, expected_size: int) -> bytes | None:
            return await self.get_source_bytes_for_job(
                raw_key,
                content_hash,
                expected_size,
            )

        try:
            recovered = await authority_module.recover_source_redaction_context(
                report,
                report_head_key,
                read_content,
            )
        except _STORE_READ_ERRORS:
            return None
        return (
            recovered
            if type(recovered) is RecoveredSourceRedactionContext
            else None
        )

    async def resolve_slice_hash(self, raw_key: str, original_hash: str) -> str | None:
        """Compatibility resolver; production authenticated paths use the exact method."""
        reader = self._reader(raw_key)
        if reader is None or not original_hash:
            return None
        try:
            meta = await reader.get_asset_meta(original_hash)
        except _STORE_READ_ERRORS:
            return None
        if meta is None:
            return None
        return meta.normalized_hash or original_hash

    async def get_source_bytes(self, content_hash: str) -> bytes | None:
        """Compatibility provider for unscoped callers predating exact-job anchors."""
        if not content_hash:
            return None
        for raw_key in self._raw_keys:
            reader = self._reader(raw_key)
            if reader is None:
                continue
            try:
                data = await reader.get_js(content_hash)
            except _STORE_READ_ERRORS:
                continue
            if data is not None:
                return data
        return None
