from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
from typing import Any

import pytest
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from pydantic import ValidationError

from bundleInspector.config import CrawlerConfig
from bundleInspector.core.source_limits import (
    CHUNKED_SOURCE_ARTIFACT_PLAINTEXT_BYTES_MAX,
    SOURCE_ARTIFACT_PLAINTEXT_BYTES_MAX,
)
from bundleInspector.storage import models
from bundleInspector.storage.artifact_store import ArtifactStore
from bundleInspector.storage.atomic import AtomicReadLimitError


def _body_ref(**updates: Any) -> models.JSReferenceBodyRef:
    values: dict[str, Any] = {
        "kind": "captured_bytes",
        "sha256": hashlib.sha256(b"captured").hexdigest(),
        "plaintext_size": len(b"captured"),
    }
    values.update(updates)
    return models.JSReferenceBodyRef(**values)


@pytest.mark.parametrize(
    ("field", "value"),
    (
        ("version", 2),
        ("authority", "external_cache"),
        ("kind", "network_bytes"),
        ("sha256", "a" * 63),
        ("sha256", "A" * 64),
        ("plaintext_size", -1),
        ("plaintext_size", True),
        # F-05 §8.2: a body above 64 MiB is a chunked artifact; the chunked limit bounds the ref.
        ("plaintext_size", CHUNKED_SOURCE_ARTIFACT_PLAINTEXT_BYTES_MAX + 1),
        ("extra_field", "not-allowed"),
    ),
)
def test_body_ref_is_closed_versioned_and_bounded(field: str, value: Any) -> None:
    with pytest.raises(ValidationError):
        _body_ref(**{field: value})


def test_body_ref_is_frozen_and_accepts_both_body_kinds_at_size_boundaries() -> None:
    empty_inline = _body_ref(
        kind="inline_utf8",
        sha256=hashlib.sha256(b"").hexdigest(),
        plaintext_size=0,
    )
    upper_bound = _body_ref(plaintext_size=SOURCE_ARTIFACT_PLAINTEXT_BYTES_MAX)

    assert empty_inline.authority == "job_artifact_store"
    assert upper_bound.plaintext_size == SOURCE_ARTIFACT_PLAINTEXT_BYTES_MAX
    with pytest.raises(ValidationError):
        upper_bound.plaintext_size = 1


@pytest.mark.parametrize(
    "raw_fields",
    (
        {"captured_content": b"captured"},
        {"inline_content": "const inline = true;"},
        {
            "captured_content": b"captured",
            "inline_content": "const inline = true;",
        },
    ),
)
def test_js_reference_rejects_simultaneous_raw_and_descriptor_authority(
    raw_fields: dict[str, object],
) -> None:
    with pytest.raises(ValidationError, match="authorit"):
        models.JSReference(
            url="https://example.test/app.js",
            body_ref=_body_ref(),
            **raw_fields,
        )


def test_js_reference_rejects_simultaneous_inline_and_captured_raw_bodies() -> None:
    with pytest.raises(ValidationError, match="authorit"):
        models.JSReference(
            url="https://example.test/app.js",
            captured_content=b"captured",
            inline_content="const inline = true;",
        )


def test_checkpoint_v2_shape_and_legacy_checkpoint_readability() -> None:
    descriptor = _body_ref()
    current = models.PipelineCheckpoint(
        schema_version=2,
        job_id="job-v2",
        js_refs=[
            models.JSReference(
                url="https://example.test/app.js",
                body_ref=descriptor,
            )
        ],
    )
    current_payload = json.loads(current.model_dump_json())

    assert current_payload["schema_version"] == 2
    assert current_payload["js_refs"][0]["body_ref"] == descriptor.model_dump(mode="json")
    assert current_payload["js_refs"][0]["captured_content"] is None
    assert current_payload["js_refs"][0]["inline_content"] is None

    legacy_payload = {
        "job_id": "legacy-schema-less",
        "js_refs": [
            {
                "url": "https://example.test/legacy.js",
                "captured_content": "bGVnYWN5",
            }
        ],
    }
    legacy = models.PipelineCheckpoint.model_validate_json(json.dumps(legacy_payload))
    assert legacy.schema_version == 1
    assert legacy.js_refs[0].captured_content == b"legacy"

    v1_payload = {**legacy_payload, "job_id": "legacy-v1", "schema_version": 1}
    v1 = models.PipelineCheckpoint.model_validate(v1_payload)
    assert v1.schema_version == 1
    assert v1.js_refs[0].captured_content == b"legacy"

    with pytest.raises(ValidationError):
        models.PipelineCheckpoint.model_validate(
            {**legacy_payload, "schema_version": 999}
        )


def test_checkpoint_versions_reject_wrong_body_encoding() -> None:
    with pytest.raises(ValidationError, match="schema v1"):
        models.PipelineCheckpoint(
            schema_version=1,
            job_id="invalid-v1-descriptor",
            js_refs=[
                models.JSReference(
                    url="https://example.test/descriptor.js",
                    body_ref=_body_ref(),
                )
            ],
        )

    for raw_ref in (
        models.JSReference(
            url="https://example.test/captured.js",
            captured_content=b"captured",
        ),
        models.JSReference(
            url="https://example.test/inline.js",
            inline_content="const inline = true;",
        ),
    ):
        with pytest.raises(ValidationError, match="schema v2"):
            models.PipelineCheckpoint(
                schema_version=2,
                job_id="invalid-v2-raw",
                js_refs=[raw_ref],
            )


async def test_artifact_store_exact_read_verifies_hash_size_and_missing(
    tmp_path: Path,
) -> None:
    store = ArtifactStore(tmp_path / "artifacts")
    content = b"const exact = true;"
    content_hash, _ = await store.store_js(content, "https://example.test/app.js")

    assert await store.get_js_exact(content_hash, len(content)) == content
    assert await store.get_js_exact("f" * 64, len(content)) is None
    assert await store.get_js_exact("not-a-hash", len(content)) is None
    assert await store.get_js_exact(content_hash, -1) is None
    assert await store.get_js_exact(content_hash, True) is None
    assert (
        await store.get_js_exact(
            content_hash,
            SOURCE_ARTIFACT_PLAINTEXT_BYTES_MAX + 1,
        )
        is None
    )

    with pytest.raises(AtomicReadLimitError):
        await store.get_js_exact(content_hash, len(content) - 1)
    with pytest.raises(ValueError, match="envelope"):
        await store.get_js_exact(content_hash, len(content) + 1)


async def test_artifact_store_exact_read_rejects_hash_mismatch_and_tamper(
    tmp_path: Path,
) -> None:
    store = ArtifactStore(tmp_path / "artifacts")
    content = b"const protected = true;"
    content_hash, _ = await store.store_js(content, "https://example.test/app.js")
    payload_path = store.base_path / "js" / f"{content_hash}.js"

    sealed = payload_path.read_bytes()
    payload_path.write_bytes(sealed[:-1] + bytes([sealed[-1] ^ 1]))
    with pytest.raises(InvalidTag):
        await store.get_js_exact(content_hash, len(content))

    wrong_hash = "0" * 64
    if wrong_hash == content_hash:
        wrong_hash = "1" * 64
    wrong_path = store.base_path / "js" / f"{wrong_hash}.js"
    wrong_path.write_bytes(store._seal(wrong_path, content))
    with pytest.raises(ValueError, match="content hash mismatch"):
        await store.get_js_exact(wrong_hash, len(content))


async def test_artifact_store_exact_read_rejects_wrong_key(tmp_path: Path) -> None:
    store = ArtifactStore(tmp_path / "artifacts")
    content = b"const keyBound = true;"
    content_hash, _ = await store.store_js(content, "https://example.test/app.js")
    store._cipher = AESGCM(os.urandom(32))

    with pytest.raises(InvalidTag):
        await store.get_js_exact(content_hash, len(content))


class _ReportedLengthBytes(bytes):
    reported_length: int

    def __new__(cls, payload: bytes, reported_length: int) -> _ReportedLengthBytes:
        instance = super().__new__(cls, payload)
        instance.reported_length = reported_length
        return instance

    def __len__(self) -> int:
        return self.reported_length


async def test_store_js_checks_64_mib_boundary_before_hashing_or_sealing(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    store = ArtifactStore(tmp_path / "artifacts")

    class _BoundaryReached(RuntimeError):
        pass

    seal_calls = 0

    def stop_at_seal(_path: Path, _payload: bytes) -> bytes:
        nonlocal seal_calls
        seal_calls += 1
        raise _BoundaryReached

    monkeypatch.setattr(store, "_seal", stop_at_seal)
    at_limit = _ReportedLengthBytes(b"x", SOURCE_ARTIFACT_PLAINTEXT_BYTES_MAX)
    with pytest.raises(_BoundaryReached):
        await store.store_js(at_limit, "https://example.test/limit.js")
    assert seal_calls == 1

    # F-05 §8.2: above 64 MiB the body goes to the chunked writer, never the single envelope, and
    # the chunked storage limit is checked before hashing or sealing.
    chunked_calls = 0

    def stop_at_chunked(_path: Path, _content: bytes) -> bool:
        nonlocal chunked_calls
        chunked_calls += 1
        raise _BoundaryReached

    monkeypatch.setattr(store, "_store_chunked_js_sync", stop_at_chunked)
    above_single = _ReportedLengthBytes(b"x", SOURCE_ARTIFACT_PLAINTEXT_BYTES_MAX + 1)
    with pytest.raises(_BoundaryReached):
        await store.store_js(above_single, "https://example.test/chunked.js")
    assert (seal_calls, chunked_calls) == (1, 1)

    above_limit = _ReportedLengthBytes(
        b"x",
        CHUNKED_SOURCE_ARTIFACT_PLAINTEXT_BYTES_MAX + 1,
    )
    with pytest.raises(ValueError, match="1 GiB"):
        await store.store_js(above_limit, "https://example.test/too-large.js")
    assert (seal_calls, chunked_calls) == (1, 1)


def test_crawler_max_file_size_matches_artifact_plaintext_boundary() -> None:
    config = CrawlerConfig(max_file_size=SOURCE_ARTIFACT_PLAINTEXT_BYTES_MAX)
    assert config.max_file_size == SOURCE_ARTIFACT_PLAINTEXT_BYTES_MAX

    with pytest.raises(ValidationError, match="max_file_size"):
        CrawlerConfig(max_file_size=SOURCE_ARTIFACT_PLAINTEXT_BYTES_MAX + 1)

    with pytest.raises(ValidationError, match="max_file_size"):
        config.max_file_size = SOURCE_ARTIFACT_PLAINTEXT_BYTES_MAX + 1
    assert config.max_file_size == SOURCE_ARTIFACT_PLAINTEXT_BYTES_MAX
