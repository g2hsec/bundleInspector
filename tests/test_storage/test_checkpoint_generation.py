from __future__ import annotations

import hashlib
import hmac
import re

import pytest
from cryptography.exceptions import InvalidTag

from bundleInspector.storage.finding_store import FindingStore
from bundleInspector.storage.job_repository import JobAccessError, JobRepository
from bundleInspector.storage.models import PipelineCheckpoint

_HTTP_AUTHORITY_BINDING_KEY_DOMAIN = (
    b"bundleInspector/http-cross-asset-authority-v1/binding-key\x00"
)


async def _stored_checkpoint(
    tmp_path,
    *,
    job_id: str = "checkpoint-job",
    principal_id: str = "local",
) -> tuple[JobRepository, FindingStore, PipelineCheckpoint]:
    cache_path = tmp_path / "cache"
    repository = JobRepository(cache_path)
    repository.register_owner(job_id, principal_id)
    store = FindingStore(cache_path / job_id)
    checkpoint = PipelineCheckpoint(
        schema_version=2,
        job_id=job_id,
        seed_urls=["https://example.test/"],
        stage="analyze",
    )
    await store.store_checkpoint(checkpoint)
    return repository, store, checkpoint


def test_http_authority_binding_key_is_stable_domain_separated_and_opt_in(tmp_path) -> None:
    store_path = tmp_path / "cache" / "authority-job"
    store = FindingStore(store_path)
    checkpoint_key_path = store_path / ".checkpoint-key"

    assert not checkpoint_key_path.exists()
    with pytest.raises(FileNotFoundError):
        store.http_authority_binding_key()
    assert not checkpoint_key_path.exists()

    first = store.http_authority_binding_key(create=True)
    checkpoint_key = checkpoint_key_path.read_bytes()
    restarted = FindingStore(store_path)
    second = restarted.http_authority_binding_key()

    assert len(first) == hashlib.sha256().digest_size == 32
    assert hmac.compare_digest(first, second)
    assert not hmac.compare_digest(first, checkpoint_key)
    assert hmac.compare_digest(
        first,
        hmac.new(
            checkpoint_key,
            _HTTP_AUTHORITY_BINDING_KEY_DOMAIN,
            hashlib.sha256,
        ).digest(),
    )


@pytest.mark.asyncio
async def test_checkpoint_generation_is_stable_until_atomic_overwrite(tmp_path) -> None:
    repository, store, checkpoint = await _stored_checkpoint(tmp_path)
    checkpoint_path = store.base_path / "checkpoint.json"
    sealed_payload = checkpoint_path.read_bytes()

    direct = await store.get_checkpoint_snapshot()
    first = await repository.get_checkpoint_snapshot(checkpoint.job_id, "local")
    restarted = await JobRepository(repository.base_path).get_checkpoint_snapshot(
        checkpoint.job_id,
        "local",
    )

    assert direct is not None
    assert direct[1].size_bytes == len(sealed_payload)
    assert direct[1].content_sha256 == hashlib.sha256(sealed_payload).hexdigest()
    assert first is not None and restarted is not None
    assert first[0] == checkpoint
    assert first[1] == restarted[1]
    assert re.fullmatch(r"[0-9a-f]{64}", first[1].token)
    assert checkpoint.job_id not in first[1].token
    assert await repository.checkpoint_generation_matches(
        checkpoint.job_id,
        "local",
        first[1],
    )
    assert checkpoint_path.read_bytes() == sealed_payload

    replacement = checkpoint.model_copy(update={"stage": "correlate"})
    await store.store_checkpoint(replacement)
    second = await repository.get_checkpoint_snapshot(checkpoint.job_id, "local")

    assert second is not None
    assert second[0].stage == "correlate"
    assert second[1] != first[1]
    assert not await repository.checkpoint_generation_matches(
        checkpoint.job_id,
        "local",
        first[1],
    )
    assert await repository.checkpoint_generation_matches(
        checkpoint.job_id,
        "local",
        second[1],
    )


@pytest.mark.asyncio
async def test_checkpoint_snapshot_and_recheck_reject_cross_principal(tmp_path) -> None:
    repository, _, checkpoint = await _stored_checkpoint(tmp_path)
    snapshot = await repository.get_checkpoint_snapshot(checkpoint.job_id, "local")
    assert snapshot is not None

    with pytest.raises(JobAccessError):
        await repository.get_checkpoint_snapshot(checkpoint.job_id, "mallory")
    with pytest.raises(JobAccessError):
        await repository.checkpoint_generation_matches(
            checkpoint.job_id,
            "mallory",
            snapshot[1],
        )


@pytest.mark.asyncio
async def test_checkpoint_snapshot_and_recheck_reject_ciphertext_tamper(tmp_path) -> None:
    repository, store, checkpoint = await _stored_checkpoint(tmp_path)
    snapshot = await repository.get_checkpoint_snapshot(checkpoint.job_id, "local")
    assert snapshot is not None
    checkpoint_path = store.base_path / "checkpoint.json"
    tampered = bytearray(checkpoint_path.read_bytes())
    tampered[-1] ^= 1
    checkpoint_path.write_bytes(tampered)

    with pytest.raises(InvalidTag):
        await repository.get_checkpoint_snapshot(checkpoint.job_id, "local")
    with pytest.raises(InvalidTag):
        await repository.checkpoint_generation_matches(
            checkpoint.job_id,
            "local",
            snapshot[1],
        )
    assert checkpoint_path.read_bytes() == tampered


@pytest.mark.asyncio
async def test_checkpoint_snapshot_is_strictly_existing_and_owner_authenticated(tmp_path) -> None:
    cache_path = tmp_path / "cache"
    repository = JobRepository(cache_path)

    with pytest.raises(FileNotFoundError):
        await repository.get_checkpoint_snapshot("missing-job", "local")
    assert not (cache_path / "missing-job").exists()

    ownerless_path = cache_path / "ownerless-job"
    store = FindingStore(ownerless_path)
    await store.store_checkpoint(PipelineCheckpoint(job_id="ownerless-job"))
    with pytest.raises(JobAccessError):
        await repository.get_checkpoint_snapshot("ownerless-job", "local")
    assert not (ownerless_path / ".owner").exists()
