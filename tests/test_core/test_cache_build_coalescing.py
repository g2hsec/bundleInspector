"""Deterministic spawned-worker checks for cold parse/IR build ownership."""

from __future__ import annotations

import hashlib
import json
import multiprocessing
import os
import sys
from dataclasses import replace

import pytest

from bundleInspector.config import Config
from bundleInspector.core.ir_cache_runtime import build_cached_ir
from bundleInspector.core.parse_cache_runtime import (
    bind_parser_source,
    ir_cache_access,
    worker_parser,
)
from bundleInspector.parser.ir_builder import IRBuilder
from bundleInspector.parser.js_parser import JSParser
from bundleInspector.storage.artifact_store import ArtifactStore
from bundleInspector.storage.parse_cache import ParseCacheIdentity, ProtectedParseCache


def _build_worker(path, kind, role, entered, release, missed, output):
    os.environ.pop("BUNDLEINSPECTOR_NATIVE_PARSER", None)
    source = 'const privateMarker = "a"; fetch("/api/a", {body: privateMarker});'
    body = source.encode()
    digest = hashlib.sha256(body).hexdigest()
    parser = worker_parser(Config(performance={
        "execution": "isolated", "parse_cache_enabled": kind == "parse",
        "ir_cache_enabled": kind == "ir",
    }), ArtifactStore(path))
    cache = parser._cache
    original_get = cache.get

    def get(identity):
        value = original_get(identity)
        if value is None:
            missed.set()
        return value

    cache.get = get
    builds = 0
    native_code = (JSParser.parse if kind == "parse" else IRBuilder.build).__code__

    def observe(frame, event, _argument):
        nonlocal builds
        if event == "call" and frame.f_code is native_code:
            builds += 1
            if role == "owner":
                entered.set()
                if not release.poll(20):
                    raise TimeoutError("test build was not released")
                release.recv()

    try:
        with bind_parser_source(parser, digest, digest, body):
            if kind == "ir":
                parsed = parser.parse(source)
                access = ir_cache_access(parser, parsed, source, None)
            sys.setprofile(observe)
            try:
                if kind == "parse":
                    result = vars(parser.parse(source))
                else:
                    result = build_cached_ir(
                        IRBuilder(), parsed, "same.js", digest, cache_access=access,
                    ).model_dump(mode="json")
            finally:
                sys.setprofile(None)
        output.put((role, builds, hashlib.sha256(json.dumps(result, sort_keys=True).encode()).hexdigest()))
    except BaseException as error:
        output.put((role, "error", type(error).__name__))
        raise


def _stop(processes):
    for process in processes:
        if process.is_alive():
            process.terminate()
    for process in processes:
        process.join(10)
        if process.is_alive():
            process.kill()
            process.join(10)


@pytest.mark.parametrize("kind", ["parse", "ir"])
@pytest.mark.parametrize("failed_owner", [False, True])
def test_same_key_cold_workers_coalesce_and_recover_after_owner_exit(tmp_path, kind, failed_owner):
    context = multiprocessing.get_context("spawn")
    path = tmp_path / "artifacts"
    ArtifactStore(path)
    entered = context.Event()
    release_reader, release_writer = context.Pipe(duplex=False)
    owner_missed, waiter_missed = context.Event(), context.Event()
    output = context.Queue()
    owner = context.Process(target=_build_worker, args=(
        path, kind, "owner", entered, release_reader, owner_missed, output,
    ))
    waiter = context.Process(target=_build_worker, args=(
        path, kind, "waiter", entered, release_reader, waiter_missed, output,
    ))
    processes = [owner, waiter]
    try:
        owner.start()
        assert entered.wait(20), "owner did not enter native work"
        waiter.start()
        assert waiter_missed.wait(20), "waiter did not observe the cold cache"
        if failed_owner:
            owner.terminate()
            owner.join(10)
            assert not owner.is_alive()
        else:
            release_writer.send(None)
        results = [output.get(timeout=20) for _ in range(1 if failed_owner else 2)]
        for process in processes:
            process.join(10)
            assert not process.is_alive()
        assert waiter.exitcode == 0
        if failed_owner:
            assert results[0][0:2] == ("waiter", 1)
        else:
            assert owner.exitcode == 0
            assert sorted((role, count) for role, count, _ in results) == [("owner", 1), ("waiter", 0)]
            assert results[0][2] == results[1][2]
        sidecars = list((path / "ast").glob(".bundleinspector-build-lease-*"))
        assert len(sidecars) == 1 and sidecars[0].stat().st_size == 0
        entries = list((path / "ast").glob("*.pcache"))
        assert len(entries) == 1 and b"privateMarker" not in entries[0].read_bytes()
    finally:
        _stop([process for process in processes if process.pid is not None])
        release_reader.close()
        release_writer.close()
        output.close()
        output.join_thread()


def _identity():
    return ParseCacheIdentity(
        raw_source_sha256="a" * 64, normalized_source_sha256="a" * 64,
        parsed_source_sha256="a" * 64, language="javascript", parser_backend="test",
        parser_version="1", parser_options={}, normalization_revision="1",
        coordinate_revision="1", engine_fingerprint="b" * 64, budgets={},
    )


def _hold_lease(path, language, entered, release):
    cache = ProtectedParseCache(ArtifactStore(path))
    with cache.build_lease(replace(_identity(), language=language)):
        entered.set()
        if not release.wait(20):
            raise TimeoutError("test lease was not released")


def test_different_build_shards_leave_each_other_and_generation_transactions_available(tmp_path):
    context = multiprocessing.get_context("spawn")
    cache = ProtectedParseCache(ArtifactStore(tmp_path))
    first = _identity()
    second = next(
        replace(first, language=str(index)) for index in range(256)
        if cache._build_lease_path(replace(first, language=str(index))) != cache._build_lease_path(first)
    )
    entered = [context.Event(), context.Event()]
    release = context.Event()
    processes = [context.Process(target=_hold_lease, args=(tmp_path, candidate.language, event, release))
                 for candidate, event in zip((first, second), entered, strict=True)]
    try:
        processes[0].start()
        assert entered[0].wait(20)
        # Store initialization in the second worker takes the generation lock;
        # it and a distinct build shard must both be free during expensive work.
        processes[1].start()
        assert entered[1].wait(20)
        release.set()
        for process in processes:
            process.join(10)
            assert process.exitcode == 0
        assert len(list((tmp_path / "ast").glob(".bundleinspector-build-lease-*"))) == 2
        assert list((tmp_path / "ast").glob("*.pcache")) == []
    finally:
        release.set()
        _stop([process for process in processes if process.pid is not None])


@pytest.mark.parametrize("fault", ["case_alias", "nonempty"])
def test_invalid_regular_build_sidecar_bypasses_without_locking_or_mutation(tmp_path, monkeypatch, fault):
    from bundleInspector.storage import parse_cache

    cache = ProtectedParseCache(ArtifactStore(tmp_path))
    path = cache._build_lease_path(_identity())
    candidate = path.with_name(path.name.upper()) if fault == "case_alias" else path
    candidate.write_bytes(b"preserve")
    locks = []
    monkeypatch.setattr(parse_cache, "_lock_file", lambda handle: locks.append(handle))
    with cache.build_lease(_identity()) as result:
        assert result is None
    assert locks == []
    assert candidate.read_bytes() == b"preserve"
    assert [entry.name for entry in (tmp_path / "ast").iterdir()] == [candidate.name]
