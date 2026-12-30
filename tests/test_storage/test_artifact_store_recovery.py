from __future__ import annotations

import asyncio
import hashlib
import json
import os
import subprocess
import sys
import textwrap
import threading
import time
from pathlib import Path
from typing import Any

import pytest
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

import bundleInspector.storage.artifact_store as artifact_store_module
import bundleInspector.storage.atomic as atomic_module
from bundleInspector.core.source_limits import SOURCE_ARTIFACT_PLAINTEXT_BYTES_MAX
from bundleInspector.storage.artifact_store import ArtifactStore, ExistingArtifactReader
from bundleInspector.storage.atomic import (
    AtomicReadLimitError,
    AtomicRepairCancelledError,
    UnsafePathError,
)
from bundleInspector.storage.models import JSAsset


def _artifact_path(root: Path, content: bytes) -> tuple[str, Path]:
    content_hash = hashlib.sha256(content).hexdigest()
    return content_hash, root / "js" / f"{content_hash}.js"


def _assert_key_recovery_error(error: BaseException) -> None:
    error_type = getattr(artifact_store_module, "ArtifactKeyUnavailableError", None)
    assert error_type is not None, "ArtifactKeyUnavailableError must be public"
    assert type(error) is error_type


def _assert_alias_error(error: BaseException) -> None:
    error_type = getattr(artifact_store_module, "ArtifactPathAliasError", None)
    assert error_type is not None, "ArtifactPathAliasError must be public"
    assert type(error) is error_type


def _payload_snapshot(path: Path) -> bytes | None:
    try:
        return path.read_bytes()
    except FileNotFoundError:
        return None


def _write_plaintext_cache_set(root: Path) -> dict[str, tuple[Path, bytes]]:
    js = b"console.log('bounded legacy');"
    js_hash, js_path = _artifact_path(root, js)

    ast: dict[str, Any] = {"body": [], "sourceType": "script", "type": "Program"}
    ast_bytes = json.dumps(ast, separators=(",", ":"), sort_keys=True).encode("utf-8")
    ast_hash = hashlib.sha256(ast_bytes).hexdigest()[:16]
    ast_path = root / "ast" / f"{js_hash}_{ast_hash}.json"

    sourcemap = b'{"mappings":"","sources":[],"version":3}'
    sourcemap_hash = hashlib.sha256(sourcemap).hexdigest()[:16]
    sourcemap_path = root / "sourcemap" / f"{js_hash}_{sourcemap_hash}.map"

    for path, payload in (
        (js_path, js),
        (ast_path, ast_bytes),
        (sourcemap_path, sourcemap),
    ):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(payload)
    return {
        "js": (js_path, js),
        "ast": (ast_path, ast_bytes),
        "sourcemap": (sourcemap_path, sourcemap),
    }


def _wait_for_subprocess_path(
    path: Path,
    process: subprocess.Popen[str],
    *,
    timeout: float = 10,
) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if path.exists():
            return
        if process.poll() is not None:
            stdout, stderr = process.communicate()
            pytest.fail(
                "artifact subprocess exited before publishing "
                f"{path.name}: stdout={stdout!r}, stderr={stderr!r}"
            )
        time.sleep(0.01)
    pytest.fail(f"artifact subprocess did not publish {path.name} within {timeout}s")


def test_transaction_key_loader_requires_the_exact_key_lock_target(
    tmp_path: Path,
) -> None:
    key_path = tmp_path / ".artifact-key"
    sibling = tmp_path / "unrelated-state.json"

    with atomic_module.atomic_file_transaction(sibling) as transaction:
        with pytest.raises(ValueError, match="lock target"):
            atomic_module.load_or_create_key(
                key_path,
                transaction=transaction,
            )

    assert not key_path.exists()


@pytest.mark.asyncio
async def test_generation_lease_blocks_real_subprocess_writer_until_release(
    tmp_path: Path,
) -> None:
    root = tmp_path / "artifacts"
    store = ArtifactStore(root)
    content = b"const crossProcessGenerationLease = true;"
    content_hash = hashlib.sha256(content).hexdigest()
    control = tmp_path / "control"
    control.mkdir()
    ready = control / "ready"
    start = control / "start"
    attempting = control / "attempting"
    result = control / "result.json"
    child_script = textwrap.dedent(
        """
        import asyncio
        import json
        import sys
        import time
        from contextlib import contextmanager
        from pathlib import Path

        import bundleInspector.storage.artifact_store as artifact_store_module
        from bundleInspector.storage.artifact_store import ArtifactStore

        root, ready, start, attempting, result = map(Path, sys.argv[1:])
        content = b"const crossProcessGenerationLease = true;"
        store = ArtifactStore(root)
        original_transaction = artifact_store_module.atomic_file_transaction

        @contextmanager
        def observed_transaction(*args, **kwargs):
            attempting.write_text("attempting", encoding="utf-8")
            with original_transaction(*args, **kwargs) as transaction:
                yield transaction

        artifact_store_module.atomic_file_transaction = observed_transaction
        ready.write_text("ready", encoding="utf-8")
        deadline = time.monotonic() + 10
        while not start.exists():
            if time.monotonic() >= deadline:
                raise TimeoutError("parent did not release subprocess writer")
            time.sleep(0.01)

        async def run():
            content_hash, is_new = await store.store_js(
                content,
                "https://example.test/subprocess.js",
            )
            readback = await store.get_js(content_hash)
            result.write_text(
                json.dumps(
                    {
                        "content_hash": content_hash,
                        "is_new": is_new,
                        "readback": readback.decode("utf-8"),
                    },
                    sort_keys=True,
                ),
                encoding="utf-8",
            )

        asyncio.run(run())
        """
    )
    process = subprocess.Popen(
        [
            sys.executable,
            "-c",
            child_script,
            str(root),
            str(ready),
            str(start),
            str(attempting),
            str(result),
        ],
        cwd=Path.cwd(),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        _wait_for_subprocess_path(ready, process)
        with atomic_module.atomic_file_transaction(root / ".artifact-key"):
            start.write_text("start", encoding="utf-8")
            _wait_for_subprocess_path(attempting, process)
            await asyncio.sleep(0.5)
            assert process.poll() is None
            assert not result.exists()

        _wait_for_subprocess_path(result, process)
        stdout, stderr = process.communicate(timeout=10)
        assert process.returncode == 0, (stdout, stderr)
        assert json.loads(result.read_text(encoding="utf-8")) == {
            "content_hash": content_hash,
            "is_new": True,
            "readback": content.decode("utf-8"),
        }
        assert await store.get_js(content_hash) == content
    finally:
        if process.poll() is None:
            process.terminate()
            try:
                process.communicate(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.communicate(timeout=5)


@pytest.mark.asyncio
async def test_ast_writer_admission_matches_reader_ceiling_without_mutation(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    root = tmp_path / "artifacts"
    store = ArtifactStore(root)
    key_path = root / ".artifact-key"
    key_before = key_path.read_bytes()
    content_hash = "a" * 64
    exact_ast = {"a": 1}
    exact_payload = json.dumps(
        exact_ast,
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")
    oversized_ast = {"a": 10}
    oversized_payload = json.dumps(
        oversized_ast,
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")
    assert len(oversized_payload) == len(exact_payload) + 1
    monkeypatch.setattr(
        artifact_store_module,
        "_MAX_EXACT_JS_BYTES",
        len(exact_payload),
    )

    ast_hash = await store.store_ast(exact_ast, content_hash)
    exact_path = root / "ast" / f"{content_hash}_{ast_hash}.json"
    exact_envelope = exact_path.read_bytes()
    assert await store.get_ast(content_hash, ast_hash) == exact_ast

    oversized_hash = hashlib.sha256(oversized_payload).hexdigest()[:16]
    oversized_path = root / "ast" / f"{content_hash}_{oversized_hash}.json"
    with pytest.raises(ValueError, match="AST artifact plaintext exceeds"):
        await store.store_ast(oversized_ast, content_hash)

    assert not oversized_path.exists()
    assert exact_path.read_bytes() == exact_envelope
    assert key_path.read_bytes() == key_before


@pytest.mark.asyncio
async def test_sourcemap_writer_admission_matches_reader_ceiling_without_mutation(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    root = tmp_path / "artifacts"
    store = ArtifactStore(root)
    key_path = root / ".artifact-key"
    key_before = key_path.read_bytes()
    js_hash = "b" * 64
    exact_content = b"{}"
    oversized_content = b"{x}"
    assert len(oversized_content) == len(exact_content) + 1
    monkeypatch.setattr(
        artifact_store_module,
        "_MAX_EXACT_JS_BYTES",
        len(exact_content),
    )

    sourcemap_hash = await store.store_sourcemap(exact_content, js_hash)
    exact_path = root / "sourcemap" / f"{js_hash}_{sourcemap_hash}.map"
    exact_envelope = exact_path.read_bytes()
    assert await store.get_sourcemap(js_hash, sourcemap_hash) == exact_content

    oversized_hash = hashlib.sha256(oversized_content).hexdigest()[:16]
    oversized_path = root / "sourcemap" / f"{js_hash}_{oversized_hash}.map"
    with pytest.raises(ValueError, match="source map artifact plaintext exceeds"):
        await store.store_sourcemap(oversized_content, js_hash)

    assert not oversized_path.exists()
    assert exact_path.read_bytes() == exact_envelope
    assert key_path.read_bytes() == key_before


@pytest.mark.asyncio
async def test_metadata_writer_admission_matches_reader_ceiling_without_mutation(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    root = tmp_path / "artifacts"
    store = ArtifactStore(root)
    key_path = root / ".artifact-key"
    key_before = key_path.read_bytes()
    exact_asset = JSAsset(
        url="https://example.test/exact.js",
        content=b"const exactMetadataBoundary = true;",
    )
    exact_asset.compute_hash()
    exact_data = artifact_store_module.redact_tree(
        exact_asset.model_dump(
            mode="json",
            exclude={"content", "sourcemap_content"},
        ),
    )
    exact_payload = json.dumps(exact_data, indent=2).encode("utf-8")
    oversized_asset = JSAsset(
        url="https://example.test/oversized.js",
        content=b"const oversizedMetadataBoundary = true;",
        headers={"x-padding": "x" * len(exact_payload)},
    )
    oversized_asset.compute_hash()
    oversized_data = artifact_store_module.redact_tree(
        oversized_asset.model_dump(
            mode="json",
            exclude={"content", "sourcemap_content"},
        ),
    )
    oversized_payload = json.dumps(oversized_data, indent=2).encode("utf-8")
    assert len(oversized_payload) > len(exact_payload)
    monkeypatch.setattr(
        artifact_store_module,
        "_MAX_LEGACY_ASSET_META_BYTES",
        len(exact_payload),
    )

    await store.store_asset_meta(exact_asset)
    exact_path = root / "meta" / f"{exact_asset.content_hash}.json"
    exact_plaintext = exact_path.read_bytes()
    assert exact_plaintext == exact_payload
    assert exact_plaintext.startswith(b"{")
    assert not exact_plaintext.startswith(artifact_store_module._SEALED_MAGIC)
    recovered = await store.get_asset_meta(exact_asset.content_hash)
    assert recovered is not None
    assert recovered.url == exact_asset.url
    assert recovered.content_hash == exact_asset.content_hash

    monkeypatch.setattr(
        artifact_store_module,
        "_MAX_LEGACY_ASSET_META_BYTES",
        len(oversized_payload) - 1,
    )
    oversized_path = root / "meta" / f"{oversized_asset.content_hash}.json"
    with pytest.raises(ValueError, match="asset metadata JSON exceeds"):
        await store.store_asset_meta(oversized_asset)

    assert not oversized_path.exists()
    assert exact_path.read_bytes() == exact_plaintext
    assert key_path.read_bytes() == key_before


@pytest.mark.asyncio
async def test_new_key_generation_wins_before_stale_live_store_mutation(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    root = tmp_path / "artifacts"
    stale_store = ArtifactStore(root)
    stale_key = (root / ".artifact-key").read_bytes()
    (root / ".artifact-key").unlink()
    content = b"const staleGenerationMustNotCommit = true;"
    content_hash, target = _artifact_path(root, content)
    preflight_complete = threading.Event()
    release_preflight = threading.Event()
    stale_target_write = threading.Event()
    original_preflight = ArtifactStore._validate_plaintext_cache_before_key_creation
    original_write = atomic_module._write_payload_locked

    def pause_after_clean_preflight(store: ArtifactStore) -> None:
        original_preflight(store)
        preflight_complete.set()
        assert release_preflight.wait(timeout=5)

    def observe_stale_target_write(path: Path, payload: bytes) -> None:
        if path == target:
            stale_target_write.set()
        original_write(path, payload)

    monkeypatch.setattr(
        ArtifactStore,
        "_validate_plaintext_cache_before_key_creation",
        pause_after_clean_preflight,
    )
    monkeypatch.setattr(
        atomic_module,
        "_write_payload_locked",
        observe_stale_target_write,
    )

    initializer = asyncio.create_task(asyncio.to_thread(ArtifactStore, root))
    assert await asyncio.to_thread(preflight_complete.wait, 5)
    stale_write = asyncio.create_task(
        stale_store.store_js(content, "https://example.test/stale.js")
    )
    wrote_before_key_creation = await asyncio.to_thread(stale_target_write.wait, 0.25)
    release_preflight.set()
    recovered_store = await initializer

    with pytest.raises(artifact_store_module.ArtifactKeyUnavailableError):
        await stale_write

    assert wrote_before_key_creation is False
    assert (root / ".artifact-key").read_bytes() != stale_key
    assert not target.exists()
    assert await recovered_store.store_js(
        content,
        "https://example.test/recovered.js",
    ) == (content_hash, True)
    assert await recovered_store.get_js(content_hash) == content


@pytest.mark.asyncio
async def test_old_generation_write_wins_and_missing_key_recovery_refuses_it(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    root = tmp_path / "artifacts"
    old_store = ArtifactStore(root)
    old_key = (root / ".artifact-key").read_bytes()
    content = b"const oldGenerationCommitsBeforeRecovery = true;"
    content_hash, target = _artifact_path(root, content)
    writer_at_mutation = threading.Event()
    release_writer = threading.Event()
    initializer_finished = threading.Event()
    original_write = atomic_module._write_payload_locked

    def pause_target_mutation(path: Path, payload: bytes) -> None:
        if path == target and not writer_at_mutation.is_set():
            writer_at_mutation.set()
            assert release_writer.wait(timeout=5)
        original_write(path, payload)

    def initialize_store() -> ArtifactStore:
        try:
            return ArtifactStore(root)
        finally:
            initializer_finished.set()

    monkeypatch.setattr(
        atomic_module,
        "_write_payload_locked",
        pause_target_mutation,
    )

    old_write = asyncio.create_task(
        old_store.store_js(content, "https://example.test/old.js")
    )
    assert await asyncio.to_thread(writer_at_mutation.wait, 5)
    (root / ".artifact-key").unlink()
    initializer = asyncio.create_task(asyncio.to_thread(initialize_store))
    finished_before_old_write = await asyncio.to_thread(initializer_finished.wait, 0.25)
    release_writer.set()

    assert await old_write == (content_hash, True)
    with pytest.raises(artifact_store_module.ArtifactKeyUnavailableError):
        await initializer

    assert finished_before_old_write is False
    assert not (root / ".artifact-key").exists()
    envelope = target.read_bytes()
    nonce_start = len(artifact_store_module._SEALED_MAGIC)
    nonce = envelope[nonce_start:nonce_start + 12]
    assert AESGCM(old_key).decrypt(
        nonce,
        envelope[nonce_start + 12:],
        target.name.encode(),
    ) == content


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "mutation",
    ("store_js", "store_ast", "store_sourcemap", "store_asset_meta", "cleanup"),
)
async def test_stale_generation_refuses_every_writable_mutation(
    tmp_path: Path,
    mutation: str,
) -> None:
    root = tmp_path / mutation
    stale_store = ArtifactStore(root)
    stale_key = (root / ".artifact-key").read_bytes()
    (root / ".artifact-key").unlink()
    current_store = ArtifactStore(root)
    current_key = (root / ".artifact-key").read_bytes()
    assert current_key != stale_key

    content_hash = "a" * 64
    target: Path
    before: bytes | None
    if mutation == "store_js":
        content = b"const staleJsMutation = true;"
        _content_hash, target = _artifact_path(root, content)
        operation = stale_store.store_js(content, "https://example.test/stale.js")
    elif mutation == "store_ast":
        ast = {"body": [], "sourceType": "script", "type": "Program"}
        ast_bytes = json.dumps(ast, separators=(",", ":"), sort_keys=True).encode()
        ast_hash = hashlib.sha256(ast_bytes).hexdigest()[:16]
        target = root / "ast" / f"{content_hash}_{ast_hash}.json"
        operation = stale_store.store_ast(ast, content_hash)
    elif mutation == "store_sourcemap":
        sourcemap = b'{"mappings":"","sources":[],"version":3}'
        sourcemap_hash = hashlib.sha256(sourcemap).hexdigest()[:16]
        target = root / "sourcemap" / f"{content_hash}_{sourcemap_hash}.map"
        operation = stale_store.store_sourcemap(sourcemap, content_hash)
    elif mutation == "store_asset_meta":
        asset = JSAsset(
            url="https://example.test/stale.js",
            content=b"const staleMetadataMutation = true;",
        )
        asset.compute_hash()
        target = root / "meta" / f"{asset.content_hash}.json"
        operation = stale_store.store_asset_meta(asset)
    else:
        content = b"const cleanupMustUseCurrentGeneration = true;"
        cleanup_hash, _ = await current_store.store_js(
            content,
            "https://example.test/current.js",
        )
        target = root / "js" / f"{cleanup_hash}.js"
        os.utime(target, (1, 1))
        operation = stale_store.cleanup(max_age_days=0)

    before = _payload_snapshot(target)
    with pytest.raises(artifact_store_module.ArtifactKeyUnavailableError):
        await operation

    assert (root / ".artifact-key").read_bytes() == current_key
    assert _payload_snapshot(target) == before


def test_missing_key_plaintext_casefold_alias_is_rejected_without_mutation(
    tmp_path: Path,
) -> None:
    root = tmp_path / "artifacts"
    content = b"const portableAliasMustFailClosed = true;"
    content_hash = hashlib.sha256(content).hexdigest()
    alias = root / "js" / f"{content_hash}.JS"
    alias.parent.mkdir(parents=True)
    alias.write_bytes(content)

    with pytest.raises(BaseException) as raised:
        ArtifactStore(root)

    _assert_alias_error(raised.value)
    assert not (root / ".artifact-key").exists()
    assert alias.read_bytes() == content


def test_existing_key_sealed_casefold_alias_preserves_key_payload_and_aad(
    tmp_path: Path,
) -> None:
    root = tmp_path / "artifacts"
    ArtifactStore(root)
    key_path = root / ".artifact-key"
    key = key_path.read_bytes()
    content = b"const sealedAliasUsesItsActualNameAsAad = true;"
    content_hash = hashlib.sha256(content).hexdigest()
    alias = root / "js" / f"{content_hash}.JS"
    nonce = os.urandom(12)
    envelope = (
        artifact_store_module._SEALED_MAGIC
        + nonce
        + AESGCM(key).encrypt(nonce, content, alias.name.encode())
    )
    alias.write_bytes(envelope)

    with pytest.raises(BaseException) as raised:
        ArtifactStore(root)

    _assert_alias_error(raised.value)
    assert key_path.read_bytes() == key
    assert alias.read_bytes() == envelope
    assert AESGCM(key).decrypt(
        nonce,
        envelope[len(artifact_store_module._SEALED_MAGIC) + 12:],
        alias.name.encode(),
    ) == content


@pytest.mark.asyncio
async def test_live_store_rejects_late_casefold_alias_before_read_or_write(
    tmp_path: Path,
) -> None:
    root = tmp_path / "artifacts"
    store = ArtifactStore(root)
    key = (root / ".artifact-key").read_bytes()
    content = b"const lateAliasMustRemainUntouched = true;"
    content_hash = hashlib.sha256(content).hexdigest()
    alias = root / "js" / f"{content_hash}.JS"
    nonce = os.urandom(12)
    envelope = (
        artifact_store_module._SEALED_MAGIC
        + nonce
        + AESGCM(key).encrypt(nonce, content, alias.name.encode())
    )
    alias.write_bytes(envelope)

    with pytest.raises(BaseException) as read_raised:
        await store.get_js(content_hash)
    _assert_alias_error(read_raised.value)
    with pytest.raises(BaseException) as write_raised:
        await store.store_js(content, "https://example.test/late-alias.js")
    _assert_alias_error(write_raised.value)

    assert alias.read_bytes() == envelope
    assert not any(
        path.name == f"{content_hash}.js"
        for path in (root / "js").iterdir()
    )
    assert (root / ".artifact-key").read_bytes() == key


@pytest.mark.asyncio
async def test_a_stored_file_in_another_case_is_rejected_beside_many_others(tmp_path: Path) -> None:
    root = tmp_path / "artifacts"
    store = ArtifactStore(root)
    contents = [f"fetch('/{index}');".encode() for index in range(40)]
    for content in contents:
        await store.store_js(content, "https://example.test/a.js")
    content_hash, path = _artifact_path(root, contents[7])
    assert await store.get_js(content_hash) == contents[7]
    path.rename(path.with_name("moved"))
    path.with_name("moved").rename(path.with_name(path.name.upper()))
    with pytest.raises(BaseException) as raised:
        await store.get_js(content_hash)
    _assert_alias_error(raised.value)
    other_hash, _other_path = _artifact_path(root, contents[8])
    assert await store.get_js(other_hash) == contents[8]


@pytest.mark.skipif(os.name != "nt", reason="only Windows can be asked for the stored name")
@pytest.mark.asyncio
async def test_reads_and_writes_do_not_list_the_folder(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    root = tmp_path / "artifacts"
    store = ArtifactStore(root)

    def refuse(*_args: object) -> None:
        raise AssertionError("the cost of one artifact must not grow with their number")

    monkeypatch.setattr(artifact_store_module.os, "listdir", refuse)
    monkeypatch.setattr(artifact_store_module.os, "scandir", refuse)
    content_hash, _is_new = await store.store_js(b"fetch('/one');", "https://example.test/one.js")
    assert await store.get_js(content_hash) == b"fetch('/one');"


def _deep_ast_payload() -> bytes:
    # The JSON decoder must fail with RecursionError on this payload. Up to Python 3.12 a counter
    # stops it near 3,000 levels; 3.13 (Linux) allows 10,000, and 3.14 bounds C recursion by the
    # real stack (about 11,000 levels on Windows, 65,000 on Linux). One million exceeds all of them.
    depth = max(1_000_000, sys.getrecursionlimit() * 5)
    return b'{"body":' + (b"[" * depth) + b"0" + (b"]" * depth) + b"}"


def test_missing_key_deep_ast_recursion_is_typed_and_mutation_free(
    tmp_path: Path,
) -> None:
    root = tmp_path / "artifacts"
    payload = _deep_ast_payload()
    content_hash = "a" * 64
    ast_hash = hashlib.sha256(payload).hexdigest()[:16]
    path = root / "ast" / f"{content_hash}_{ast_hash}.json"
    path.parent.mkdir(parents=True)
    path.write_bytes(payload)

    with pytest.raises(BaseException) as raised:
        ArtifactStore(root)

    _assert_key_recovery_error(raised.value)
    assert not isinstance(raised.value.__cause__, RecursionError)
    assert not (root / ".artifact-key").exists()
    assert path.read_bytes() == payload


@pytest.mark.asyncio
async def test_existing_key_deep_ast_is_isolated_and_read_normalizes_recursion(
    tmp_path: Path,
) -> None:
    root = tmp_path / "artifacts"
    ArtifactStore(root)
    payload = _deep_ast_payload()
    content_hash = "b" * 64
    ast_hash = hashlib.sha256(payload).hexdigest()[:16]
    path = root / "ast" / f"{content_hash}_{ast_hash}.json"
    key = (root / ".artifact-key").read_bytes()
    nonce = os.urandom(12)
    envelope = (
        artifact_store_module._SEALED_MAGIC
        + nonce
        + AESGCM(key).encrypt(nonce, payload, path.name.encode())
    )
    path.write_bytes(envelope)

    reopened = ArtifactStore(root)

    assert path.read_bytes() == envelope
    assert (root / ".artifact-key").read_bytes() == key
    with pytest.raises(ValueError, match="invalid AST cache payload") as raised:
        await reopened.get_ast(content_hash, ast_hash)
    assert type(raised.value) is ValueError
    assert isinstance(raised.value.__cause__, RecursionError)
    assert path.read_bytes() == envelope


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "reader_kind",
    ("get_js", "get_ast", "get_sourcemap", "get_asset_meta", "has_js"),
)
async def test_writable_compatibility_reader_uses_exact_bounded_read(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    reader_kind: str,
) -> None:
    root = tmp_path / reader_kind
    store = ArtifactStore(root)
    content_hash = "c" * 64
    derived_hash = "d" * 16
    if reader_kind in {"get_js", "has_js"}:
        path = root / "js" / f"{content_hash}.js"
        max_bytes = 64 + artifact_store_module._SEALED_OVERHEAD
    elif reader_kind == "get_ast":
        path = root / "ast" / f"{content_hash}_{derived_hash}.json"
        max_bytes = 64 + artifact_store_module._SEALED_OVERHEAD
    elif reader_kind == "get_sourcemap":
        path = root / "sourcemap" / f"{content_hash}_{derived_hash}.map"
        max_bytes = 64 + artifact_store_module._SEALED_OVERHEAD
    else:
        path = root / "meta" / f"{content_hash}.json"
        max_bytes = 64
    oversized = b"x" * (max_bytes + 1)
    path.write_bytes(oversized)
    reads: list[int] = []
    original_read = atomic_module._read_existing_regular_bytes_bounded

    def record_bounded_read(candidate: Path, *, max_bytes: int) -> bytes:
        if candidate == path:
            reads.append(max_bytes)
        return original_read(candidate, max_bytes=max_bytes)

    monkeypatch.setattr(artifact_store_module, "_MAX_EXACT_JS_BYTES", 64)
    monkeypatch.setattr(artifact_store_module, "_MAX_LEGACY_ASSET_META_BYTES", 64)
    monkeypatch.setattr(
        artifact_store_module,
        "_read_existing_regular_bytes_bounded",
        record_bounded_read,
    )
    monkeypatch.setattr(
        atomic_module,
        "_read_existing_regular_bytes_bounded",
        record_bounded_read,
    )

    if reader_kind == "get_js":
        operation = store.get_js(content_hash)
    elif reader_kind == "get_ast":
        operation = store.get_ast(content_hash, derived_hash)
    elif reader_kind == "get_sourcemap":
        operation = store.get_sourcemap(content_hash, derived_hash)
    elif reader_kind == "get_asset_meta":
        operation = store.get_asset_meta(content_hash)
    else:
        assert store.has_js(content_hash) is False
        assert reads == [max_bytes]
        assert path.read_bytes() == oversized
        return

    with pytest.raises(AtomicReadLimitError) as raised:
        await operation
    assert raised.value.path == path
    assert raised.value.max_bytes == max_bytes
    assert reads == [max_bytes]
    assert path.read_bytes() == oversized


@pytest.mark.asyncio
async def test_startup_migration_reads_each_legacy_entry_through_a_bound(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    root = tmp_path / "artifacts"
    cache = _write_plaintext_cache_set(root)
    (root / ".artifact-key").write_bytes(os.urandom(32))
    bounded_reads: list[tuple[Path, int]] = []
    original_read = atomic_module._read_existing_regular_bytes_bounded

    def record_bounded_read(path: Path, *, max_bytes: int) -> bytes:
        bounded_reads.append((path, max_bytes))
        return original_read(path, max_bytes=max_bytes)

    monkeypatch.setattr(
        artifact_store_module,
        "_read_existing_regular_bytes_bounded",
        record_bounded_read,
    )
    monkeypatch.setattr(
        atomic_module,
        "_read_existing_regular_bytes_bounded",
        record_bounded_read,
    )

    store = ArtifactStore(root)

    migrated_paths = {path for path, _max_bytes in bounded_reads}
    assert migrated_paths.issuperset(path for path, _payload in cache.values())
    assert all(
        0 < max_bytes <= SOURCE_ARTIFACT_PLAINTEXT_BYTES_MAX + 32
        for path, max_bytes in bounded_reads
        if path in {candidate for candidate, _payload in cache.values()}
    )
    js_path, js = cache["js"]
    assert js not in js_path.read_bytes()
    assert await store.get_js(js_path.stem) == js


@pytest.mark.asyncio
async def test_an_attached_store_reads_and_writes_without_reading_the_whole_cache(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
) -> None:
    root = tmp_path / "artifacts"
    owner = ArtifactStore(root)
    first = b"fetch('/first');"
    first_hash, _is_new = await owner.store_js(first, "https://example.test/1.js")

    def refuse(*_args: object, **_kwargs: object) -> None:
        raise AssertionError("an attached store must not go through all artifacts")

    monkeypatch.setattr(ArtifactStore, "_validate_portable_artifact_names", refuse)
    monkeypatch.setattr(ArtifactStore, "_migrate_plaintext_cache", refuse)
    attached = ArtifactStore.attach(root)
    assert await attached.get_js(first_hash) == first
    second = b"fetch('/second');"
    second_hash, _is_new = await attached.store_js(second, "https://example.test/2.js")
    assert await owner.get_js(second_hash) == second

    # What it reads or writes itself is still checked: a name that differs only in its case is refused.
    third_hash, third_path = _artifact_path(root, b"fetch('/third');")
    third_path.with_name(third_path.name.upper()).write_bytes(b"other")
    with pytest.raises(ValueError) as caught:
        await attached.store_js(b"fetch('/third');", "https://example.test/3.js")
    _assert_alias_error(caught.value)
    assert third_hash.upper() + ".JS" in {path.name for path in (root / "js").iterdir()}


def test_an_attached_store_needs_the_key_of_a_sealed_cache(tmp_path: Path) -> None:
    root = tmp_path / "artifacts"
    owner = ArtifactStore(root)
    asyncio.run(owner.store_js(b"fetch('/sealed');", "https://example.test/s.js"))
    (root / ".artifact-key").unlink()
    with pytest.raises(artifact_store_module.ArtifactKeyUnavailableError):
        ArtifactStore.attach(root)


@pytest.mark.asyncio
async def test_empty_and_fully_valid_plaintext_cache_create_key_and_migrate(
    tmp_path: Path,
) -> None:
    empty_root = tmp_path / "empty"
    empty_store = ArtifactStore(empty_root)
    assert len((empty_root / ".artifact-key").read_bytes()) == 32
    missing_hash = hashlib.sha256(b"missing").hexdigest()
    assert await empty_store.get_js(missing_hash) is None

    legacy_root = tmp_path / "legacy"
    cache = _write_plaintext_cache_set(legacy_root)
    store = ArtifactStore(legacy_root)

    assert len((legacy_root / ".artifact-key").read_bytes()) == 32
    assert all(path.read_bytes().startswith(b"BIC1") for path, _payload in cache.values())
    js_path, js = cache["js"]
    assert await store.get_js(js_path.stem) == js


@pytest.mark.asyncio
async def test_magic_prefix_legacy_plaintext_is_validated_by_hash_then_migrated(
    tmp_path: Path,
) -> None:
    root = tmp_path / "artifacts"
    legacy = b"BIC1; console.log('this is plaintext, not a sealed envelope');"
    content_hash, path = _artifact_path(root, legacy)
    path.parent.mkdir(parents=True)
    path.write_bytes(legacy)

    store = ArtifactStore(root)

    assert path.read_bytes().startswith(b"BIC1")
    assert path.read_bytes() != legacy
    assert await store.get_js(content_hash) == legacy


@pytest.mark.parametrize(
    ("payload", "filename_hash"),
    [
        (b"BIC1" + (b"x" * 28), "0" * 64),
        (b"invalid plaintext legacy", "1" * 64),
    ],
)
def test_missing_key_with_unverified_entry_is_typed_and_mutation_free(
    tmp_path: Path,
    payload: bytes,
    filename_hash: str,
) -> None:
    root = tmp_path / "artifacts"
    path = root / "js" / f"{filename_hash}.js"
    path.parent.mkdir(parents=True)
    path.write_bytes(payload)

    with pytest.raises(BaseException) as raised:
        ArtifactStore(root)

    _assert_key_recovery_error(raised.value)
    assert not (root / ".artifact-key").exists()
    assert path.read_bytes() == payload


@pytest.mark.asyncio
async def test_missing_key_with_existing_sealed_cache_does_not_create_replacement_key(
    tmp_path: Path,
) -> None:
    root = tmp_path / "artifacts"
    original = ArtifactStore(root)
    content = b"const keyMustNotRotate = true;"
    content_hash, _ = await original.store_js(content, "https://example.test/app.js")
    path = root / "js" / f"{content_hash}.js"
    sealed = path.read_bytes()
    (root / ".artifact-key").unlink()

    with pytest.raises(BaseException) as raised:
        ArtifactStore(root)

    _assert_key_recovery_error(raised.value)
    assert not (root / ".artifact-key").exists()
    assert path.read_bytes() == sealed


@pytest.mark.asyncio
async def test_key_disappearance_before_locked_load_cannot_create_replacement_key(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    root = tmp_path / "artifacts"
    original = ArtifactStore(root)
    content = b"const keyRaceMustFailClosed = true;"
    content_hash, _ = await original.store_js(content, "https://example.test/app.js")
    payload_path = root / "js" / f"{content_hash}.js"
    sealed = payload_path.read_bytes()
    key_path = root / ".artifact-key"
    original_load = artifact_store_module.load_or_create_key
    removed_key = False

    def remove_key_before_locked_load(
        path: Path,
        *args: Any,
        **kwargs: Any,
    ) -> bytes:
        nonlocal removed_key
        if path == key_path and not removed_key:
            key_path.unlink()
            removed_key = True
        return original_load(path, *args, **kwargs)

    monkeypatch.setattr(
        artifact_store_module,
        "load_or_create_key",
        remove_key_before_locked_load,
    )

    with pytest.raises(BaseException) as raised:
        ArtifactStore(root)

    _assert_key_recovery_error(raised.value)
    assert removed_key is True
    assert not key_path.exists()
    assert payload_path.read_bytes() == sealed


def test_missing_key_with_oversized_candidate_is_typed_and_bounded(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    root = tmp_path / "artifacts"
    payload = b"x" * 65
    content_hash, path = _artifact_path(root, payload)
    path.parent.mkdir(parents=True)
    path.write_bytes(payload)
    reads: list[int] = []
    original_read = artifact_store_module._read_existing_regular_bytes_bounded

    def record_bounded_read(candidate: Path, *, max_bytes: int) -> bytes:
        if candidate == path:
            reads.append(max_bytes)
        return original_read(candidate, max_bytes=max_bytes)

    monkeypatch.setattr(artifact_store_module, "_MAX_EXACT_JS_BYTES", 64)
    monkeypatch.setattr(
        artifact_store_module,
        "_read_existing_regular_bytes_bounded",
        record_bounded_read,
    )

    with pytest.raises(BaseException) as raised:
        ArtifactStore(root)

    _assert_key_recovery_error(raised.value)
    assert reads == [64]
    assert not (root / ".artifact-key").exists()
    assert path.read_bytes() == payload
    assert path.stem == content_hash


def test_plaintext_migration_seal_io_failure_is_primary_and_preserves_payload(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    root = tmp_path / "artifacts"
    payload = b"const legacyMustNotBeExposed = true;"
    _content_hash, path = _artifact_path(root, payload)
    path.parent.mkdir(parents=True)
    path.write_bytes(payload)
    (root / ".artifact-key").write_bytes(os.urandom(32))
    sentinel = OSError("seal entropy failure remains primary")

    def fail_seal(_self: ArtifactStore, _path: Path, _payload: bytes) -> bytes:
        raise sentinel

    monkeypatch.setattr(ArtifactStore, "_seal", fail_seal)

    with pytest.raises(OSError) as raised:
        ArtifactStore(root)

    assert raised.value is sentinel
    assert path.read_bytes() == payload


def test_missing_key_with_linked_candidate_creates_no_key_or_payload(
    tmp_path: Path,
) -> None:
    root = tmp_path / "artifacts"
    outside = tmp_path / "outside.js"
    outside.write_bytes(b"outside remains unchanged")
    content_hash = hashlib.sha256(outside.read_bytes()).hexdigest()
    candidate = root / "js" / f"{content_hash}.js"
    candidate.parent.mkdir(parents=True)
    os.link(outside, candidate)

    with pytest.raises(BaseException) as raised:
        ArtifactStore(root)

    _assert_key_recovery_error(raised.value)
    assert not (root / ".artifact-key").exists()
    assert outside.read_bytes() == b"outside remains unchanged"
    assert candidate.stat().st_ino == outside.stat().st_ino


@pytest.mark.asyncio
async def test_tampered_sealed_entry_does_not_block_startup_and_same_sha_store_repairs(
    tmp_path: Path,
) -> None:
    root = tmp_path / "artifacts"
    first = ArtifactStore(root)
    content = b"const recaptured = true;"
    content_hash, _ = await first.store_js(content, "https://example.test/app.js")
    path = root / "js" / f"{content_hash}.js"
    tampered = bytearray(path.read_bytes())
    tampered[-1] ^= 1
    path.write_bytes(tampered)
    damaged = path.read_bytes()

    reopened = ArtifactStore(root)

    assert path.read_bytes() == damaged
    with pytest.raises(InvalidTag):
        await reopened.get_js_exact(content_hash, len(content))

    repaired_hash, is_new = await reopened.store_js(
        content,
        "https://example.test/app.js",
    )

    assert repaired_hash == content_hash
    assert is_new is False
    assert path.read_bytes() != damaged
    assert await reopened.get_js_exact(content_hash, len(content)) == content


@pytest.mark.asyncio
async def test_wrong_existing_32_byte_key_isolates_entries_and_repairs_only_requested_sha(
    tmp_path: Path,
) -> None:
    root = tmp_path / "artifacts"
    original = ArtifactStore(root)
    first_content = b"const first = true;"
    second_content = b"const second = true;"
    first_hash, _ = await original.store_js(first_content, "https://example.test/first.js")
    second_hash, _ = await original.store_js(second_content, "https://example.test/second.js")
    first_path = root / "js" / f"{first_hash}.js"
    second_path = root / "js" / f"{second_hash}.js"
    first_sealed = first_path.read_bytes()
    second_sealed = second_path.read_bytes()
    wrong_key = os.urandom(32)
    (root / ".artifact-key").write_bytes(wrong_key)

    reopened = ArtifactStore(root)

    assert (root / ".artifact-key").read_bytes() == wrong_key
    assert first_path.read_bytes() == first_sealed
    assert second_path.read_bytes() == second_sealed
    with pytest.raises(InvalidTag):
        await reopened.get_js(first_hash)
    with pytest.raises(InvalidTag):
        await reopened.get_js(second_hash)

    repaired_hash, is_new = await reopened.store_js(
        first_content,
        "https://example.test/first.js",
    )

    assert (repaired_hash, is_new) == (first_hash, False)
    assert await reopened.get_js(first_hash) == first_content
    assert second_path.read_bytes() == second_sealed
    with pytest.raises(InvalidTag):
        await reopened.get_js(second_hash)


@pytest.mark.asyncio
async def test_invalid_legacy_and_oversized_entries_remain_untouched_but_startup_is_writable(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    root = tmp_path / "artifacts"
    ArtifactStore(root)
    invalid_path = root / "js" / f"{'0' * 64}.js"
    invalid_payload = b"wrong hash"
    invalid_path.write_bytes(invalid_payload)
    oversized_payload = b"z" * 65
    _oversized_hash, oversized_path = _artifact_path(root, oversized_payload)
    oversized_path.write_bytes(oversized_payload)
    monkeypatch.setattr(artifact_store_module, "_MAX_EXACT_JS_BYTES", 64)

    reopened = ArtifactStore(root)

    assert invalid_path.read_bytes() == invalid_payload
    assert oversized_path.read_bytes() == oversized_payload
    content_hash, is_new = await reopened.store_js(
        b"unrelated writable entry",
        "https://example.test/new.js",
    )
    assert is_new is True
    assert await reopened.get_js(content_hash) == b"unrelated writable entry"


@pytest.mark.asyncio
async def test_concurrent_same_sha_repair_writes_once_and_all_callers_report_existing(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    root = tmp_path / "artifacts"
    store = ArtifactStore(root)
    content = b"const concurrentRepair = true;"
    content_hash, _ = await store.store_js(content, "https://example.test/app.js")
    path = root / "js" / f"{content_hash}.js"
    damaged = bytearray(path.read_bytes())
    damaged[-1] ^= 1
    path.write_bytes(damaged)
    write_count = 0
    write_count_lock = threading.Lock()
    original_write = atomic_module._write_payload_locked

    def count_target_writes(candidate: Path, payload: bytes) -> None:
        nonlocal write_count
        if candidate == path:
            with write_count_lock:
                write_count += 1
        original_write(candidate, payload)

    monkeypatch.setattr(atomic_module, "_write_payload_locked", count_target_writes)

    results = await asyncio.gather(
        *[
            store.store_js(content, "https://example.test/app.js")
            for _index in range(16)
        ]
    )

    assert results == [(content_hash, False)] * 16
    assert write_count == 1
    assert await store.get_js_exact(content_hash, len(content)) == content


@pytest.mark.asyncio
async def test_valid_duplicate_refresh_and_missing_is_new_semantics_are_preserved(
    tmp_path: Path,
) -> None:
    root = tmp_path / "artifacts"
    store = ArtifactStore(root)
    content = b"const duplicate = true;"

    content_hash, first_is_new = await store.store_js(
        content,
        "https://example.test/app.js",
    )
    path = root / "js" / f"{content_hash}.js"
    os.utime(path, (1, 1))
    before_refresh = path.read_bytes()

    duplicate_hash, duplicate_is_new = await store.store_js(
        content,
        "https://example.test/other.js",
    )

    assert (first_is_new, duplicate_is_new) == (True, False)
    assert duplicate_hash == content_hash
    assert path.read_bytes() == before_refresh
    assert path.stat().st_mtime > 1


@pytest.mark.asyncio
async def test_same_sha_repair_never_replaces_unsafe_hardlink(
    tmp_path: Path,
) -> None:
    root = tmp_path / "artifacts"
    store = ArtifactStore(root)
    content = b"const linked = true;"
    content_hash, _ = await store.store_js(content, "https://example.test/app.js")
    path = root / "js" / f"{content_hash}.js"
    outside = tmp_path / "outside.js"
    outside.write_bytes(path.read_bytes())
    path.unlink()
    os.link(outside, path)
    outside_before = outside.read_bytes()

    with pytest.raises(UnsafePathError):
        await store.store_js(content, "https://example.test/app.js")

    assert outside.read_bytes() == outside_before
    assert path.stat().st_ino == outside.stat().st_ino


@pytest.mark.asyncio
async def test_same_sha_repair_does_not_mutate_on_io_or_cancellation(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    root = tmp_path / "artifacts"
    store = ArtifactStore(root)
    content = b"const failurePrimary = true;"
    content_hash, _ = await store.store_js(content, "https://example.test/app.js")
    path = root / "js" / f"{content_hash}.js"
    damaged = bytearray(path.read_bytes())
    damaged[-1] ^= 1
    path.write_bytes(damaged)
    damaged_bytes = path.read_bytes()
    sentinel = OSError("read failure remains primary")
    original_open = atomic_module._open_existing_regular_handle

    def fail_target_open(candidate: Path, *, writable: bool = False):
        if candidate == path:
            raise sentinel
        return original_open(candidate, writable=writable)

    monkeypatch.setattr(
        atomic_module,
        "_open_existing_regular_handle",
        fail_target_open,
    )
    with pytest.raises(OSError) as io_raised:
        await store.store_js(content, "https://example.test/app.js")
    assert io_raised.value is sentinel
    assert path.read_bytes() == damaged_bytes

    monkeypatch.setattr(
        atomic_module,
        "_open_existing_regular_handle",
        original_open,
    )
    cancellation = asyncio.CancelledError()

    def cancel_open(_path: Path, _payload: bytes) -> bytes:
        raise cancellation

    monkeypatch.setattr(store, "_open", cancel_open)
    with pytest.raises(asyncio.CancelledError) as cancel_raised:
        await store.store_js(content, "https://example.test/app.js")
    assert cancel_raised.value is cancellation
    assert path.read_bytes() == damaged_bytes


def test_pre_set_repair_cancellation_fails_before_generation_lease(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    root = tmp_path / "artifacts"
    store = ArtifactStore(root)
    key_path = root / ".artifact-key"
    key_before = key_path.read_bytes()
    content = b"const cancellationPrecedesGenerationLease = true;"
    content_hash, path = _artifact_path(root, content)
    sealed = store._seal(path, content)
    cancellation_requested = threading.Event()
    cancellation_requested.set()

    def lease_must_not_be_entered(*_args: Any, **_kwargs: Any) -> Any:
        raise AssertionError("pre-set cancellation entered the generation lease")

    def validation_must_not_run(_payload: bytes) -> None:
        raise AssertionError("pre-set cancellation reached artifact validation")

    monkeypatch.setattr(
        artifact_store_module,
        "atomic_file_transaction",
        lease_must_not_be_entered,
    )

    with pytest.raises(
        AtomicRepairCancelledError,
        match="content-addressed artifact repair cancelled before mutation",
    ):
        store._store_js_sync(
            path,
            sealed,
            validation_must_not_run,
            cancellation_requested=cancellation_requested,
        )

    assert content_hash == hashlib.sha256(content).hexdigest()
    assert not path.exists()
    assert key_path.read_bytes() == key_before


@pytest.mark.asyncio
async def test_task_cancellation_before_repair_commit_does_not_mutate(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    root = tmp_path / "artifacts"
    store = ArtifactStore(root)
    content = b"const taskCancellation = true;"
    content_hash, _ = await store.store_js(content, "https://example.test/app.js")
    path = root / "js" / f"{content_hash}.js"
    damaged = bytearray(path.read_bytes())
    damaged[-1] ^= 1
    path.write_bytes(damaged)
    damaged_bytes = path.read_bytes()
    worker_entered = threading.Event()
    release_worker = threading.Event()
    worker_finished = threading.Event()
    cancellations: list[threading.Event] = []
    original_repair = store._store_js_sync

    def blocked_repair(
        candidate: Path,
        payload: bytes,
        validate_existing: Any,
        **kwargs: Any,
    ) -> bool:
        cancellations.append(kwargs["cancellation_requested"])
        worker_entered.set()
        assert release_worker.wait(timeout=5)
        try:
            return original_repair(
                candidate,
                payload,
                validate_existing,
                **kwargs,
            )
        finally:
            worker_finished.set()

    monkeypatch.setattr(
        store,
        "_store_js_sync",
        blocked_repair,
    )
    task = asyncio.create_task(
        store.store_js(content, "https://example.test/app.js")
    )
    assert await asyncio.to_thread(worker_entered.wait, 5)

    task.cancel()
    # `cancel` only asks for the cancellation: a worker released now could commit before it arrives.
    assert await asyncio.to_thread(cancellations[0].wait, 5)
    release_worker.set()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert await asyncio.to_thread(worker_finished.wait, 5)

    assert path.read_bytes() == damaged_bytes


@pytest.mark.asyncio
async def test_task_cancellation_after_repair_commit_returns_committed_result(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    root = tmp_path / "artifacts"
    store = ArtifactStore(root)
    content = b"const committedRepair = true;"
    content_hash, _ = await store.store_js(content, "https://example.test/app.js")
    path = root / "js" / f"{content_hash}.js"
    damaged = bytearray(path.read_bytes())
    damaged[-1] ^= 1
    path.write_bytes(damaged)
    repair_committed = threading.Event()
    release_return = threading.Event()
    original_repair = store._store_js_sync

    def committed_then_blocked(
        candidate: Path,
        payload: bytes,
        validate_existing: Any,
        **kwargs: Any,
    ) -> bool:
        result = original_repair(
            candidate,
            payload,
            validate_existing,
            **kwargs,
        )
        repair_committed.set()
        assert release_return.wait(timeout=5)
        return result

    monkeypatch.setattr(
        store,
        "_store_js_sync",
        committed_then_blocked,
    )
    task = asyncio.create_task(
        store.store_js(content, "https://example.test/app.js")
    )
    assert await asyncio.to_thread(repair_committed.wait, 5)

    task.cancel()
    release_return.set()

    assert await task == (content_hash, False)
    assert await store.get_js_exact(content_hash, len(content)) == content


@pytest.mark.asyncio
async def test_existing_reader_integrity_failures_never_mutate_or_repair(
    tmp_path: Path,
) -> None:
    root = tmp_path / "artifacts"
    store = ArtifactStore(root)
    content = b"const readerStaysReadOnly = true;"
    content_hash, _ = await store.store_js(content, "https://example.test/app.js")
    path = root / "js" / f"{content_hash}.js"
    damaged = bytearray(path.read_bytes())
    damaged[-1] ^= 1
    path.write_bytes(damaged)
    damaged_bytes = path.read_bytes()
    reader = ExistingArtifactReader(root)

    with pytest.raises(InvalidTag):
        await reader.get_js_exact(content_hash, len(content))

    assert path.read_bytes() == damaged_bytes
    assert (root / ".artifact-key").exists()


def test_existing_reader_missing_key_creates_nothing(tmp_path: Path) -> None:
    root = tmp_path / "artifacts"
    (root / "js").mkdir(parents=True)
    before = {path.relative_to(root) for path in root.rglob("*")}

    with pytest.raises(FileNotFoundError):
        ExistingArtifactReader(root)

    assert {path.relative_to(root) for path in root.rglob("*")} == before
    assert not (root / ".artifact-key").exists()
