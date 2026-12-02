"""Windows observer API definitions are initialized once without partial publication."""

from __future__ import annotations

import threading
from types import SimpleNamespace

import pytest

from bundleInspector.core import process_tree_observer as observer


def test_windows_api_binding_is_lazy_and_reused(monkeypatch):
    bundle = (object(), object())
    calls = []

    def bind():
        calls.append(True)
        return bundle

    monkeypatch.setattr(observer, "_bind_windows_process_api", bind)
    backend = observer.NativeProcessBackend()
    assert calls == []
    assert backend._windows_api is None

    for _ in range(4):
        assert backend._windows_api_for_snapshot() is bundle

    assert calls == [True]
    assert backend._windows_api is bundle


def test_failed_windows_api_binding_leaves_cache_empty_and_can_retry(monkeypatch):
    failure = OSError("binding_failed")
    bundle = (object(), object())
    calls = []

    def bind():
        calls.append(True)
        if len(calls) == 1:
            raise failure
        return bundle

    monkeypatch.setattr(observer, "_bind_windows_process_api", bind)
    backend = observer.NativeProcessBackend()

    with pytest.raises(OSError) as raised:
        backend._windows_api_for_snapshot()
    assert raised.value is failure
    assert backend._windows_api is None

    assert backend._windows_api_for_snapshot() is bundle
    assert backend._windows_api_for_snapshot() is bundle
    assert calls == [True, True]


def test_concurrent_first_windows_api_bindings_publish_one_completed_bundle(monkeypatch):
    entered = threading.Event()
    release = threading.Event()
    second_attempted = threading.Event()
    bundle = (SimpleNamespace(configured=False), SimpleNamespace(configured=False))
    calls = []
    results = []
    errors = []

    def bind():
        calls.append(True)
        entered.set()
        assert release.wait(timeout=10), "test did not release API binding"
        for library in bundle:
            library.configured = True
        return bundle

    monkeypatch.setattr(observer, "_bind_windows_process_api", bind)
    backend = observer.NativeProcessBackend()
    native_lock = backend._windows_api_lock
    attempts_lock = threading.Lock()
    attempts = 0

    class ObservedLock:
        def __enter__(self):
            nonlocal attempts
            with attempts_lock:
                attempts += 1
                if attempts == 2:
                    second_attempted.set()
            native_lock.acquire()
            return self

        def __exit__(self, *_exc):
            native_lock.release()

    monkeypatch.setattr(backend, "_windows_api_lock", ObservedLock())

    def read():
        try:
            results.append(backend._windows_api_for_snapshot())
        except BaseException as error:
            errors.append(error)

    first = threading.Thread(target=read, daemon=True)
    second = threading.Thread(target=read, daemon=True)
    first.start()
    try:
        assert entered.wait(timeout=2), "first API binding did not start"
        assert backend._windows_api is None
        second.start()
        assert second_attempted.wait(timeout=2), "second reader did not attempt initialization"
        assert backend._windows_api is None
        assert results == []
        assert all(not library.configured for library in bundle)
    finally:
        release.set()
        first.join(timeout=2)
        if second.ident is not None:
            second.join(timeout=2)

    assert not first.is_alive() and not second.is_alive()
    assert errors == []
    assert calls == [True]
    assert len(results) == 2 and all(result is bundle for result in results)
    assert backend._windows_api is bundle
    assert all(library.configured for library in bundle)
