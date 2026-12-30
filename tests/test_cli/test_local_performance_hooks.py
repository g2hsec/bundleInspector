"""Focused native-local observation hooks; no input files or network are used."""

from __future__ import annotations

import asyncio
import hashlib
import json
from types import SimpleNamespace

import pytest

from bundleInspector.core import performance_cli as hooks
from bundleInspector.core.performance_metrics import PerformanceCollector, activate_collector
from tests.fixtures.runtime_traits import originally_raised


def _asset(content=b"abc", url="file:///private/input.js"):
    return SimpleNamespace(content=content, url=url, language_hint="javascript")


def _run(flow, collector=None):
    collector = collector or PerformanceCollector()
    with activate_collector(collector):
        result = asyncio.run(hooks.observe_local_analysis(flow)())
    return result, collector.finish()


def test_disabled_hooks_do_not_inspect_inputs_or_compute_identity(monkeypatch):
    def unexpected(*_args, **_kwargs):
        raise AssertionError("expensive helper called while off")

    monkeypatch.setattr(hooks.importlib.metadata, "distributions", unexpected)
    sentinel = object()

    async def native():
        hooks.record_local_asset(object(), "admitted")
        hooks.record_local_stage("Normalize")
        hooks.bind_local_identity(object(), "unused")
        hooks.finalize_local_assets()
        hooks.record_local_checkpoint(object())
        with hooks.observe_local_checkpoint(object()):
            pass
        return sentinel

    assert asyncio.run(hooks.observe_local_analysis(native)()) is sentinel


def test_success_uses_admitted_bytes_and_deduplicates_admission():
    asset = _asset()
    sentinel = object()

    async def native():
        hooks.record_local_asset(asset, "admitted")
        hooks.record_local_asset(asset, "admitted")
        hooks.record_local_asset(asset, "started")
        asset.content = b"a much longer normalized representation"
        hooks.record_local_asset(asset, "completed")
        hooks.finalize_local_assets()
        return sentinel

    result, receipt = _run(native)
    assert result is sentinel
    assert receipt["work"]["asset"]["admitted"] == {"count": 1, "bytes": 3}
    assert receipt["work"]["asset"]["completed"] == {"count": 1, "bytes": 3}
    assert receipt["work"]["asset"]["failed"] == {"count": 0, "bytes": 0}
    assert receipt["metadata"]["workload_manifest_digest"] is not None
    assert hooks._local_observation.get() is None


def test_parse_failure_and_untouched_admission_have_distinct_terminals():
    first, untouched = _asset(b"a"), _asset(b"bc", "file:///private/second.js")

    async def native():
        for asset in (first, untouched):
            hooks.record_local_asset(asset, "admitted")
        hooks.record_local_asset(first, "started")
        hooks.record_local_asset(first, "failed")
        return "native-result"

    result, receipt = _run(native)
    assert result == "native-result"
    assert receipt["work"]["asset"]["failed"] == {"count": 1, "bytes": 1}
    assert receipt["work"]["asset"]["not_started"] == {"count": 1, "bytes": 2}
    assert receipt["work"]["asset"]["completed"] == {"count": 0, "bytes": 0}


@pytest.mark.parametrize(
    ("error", "status"),
    [
        (ValueError("private native error"), "failed"),
        (asyncio.CancelledError("private native error"), "cancelled"),
        (KeyboardInterrupt("private native error"), "cancelled"),
    ],
)
def test_abort_preserves_exception_identity_and_closes_only_started_work(error, status):
    started, untouched = _asset(b"a"), _asset(b"bc")
    collector = PerformanceCollector()

    async def native():
        hooks.record_local_asset(started, "admitted")
        hooks.record_local_asset(untouched, "admitted")
        hooks.record_local_asset(started, "started")
        raise error

    with activate_collector(collector), pytest.raises(type(error)) as caught:
        asyncio.run(hooks.observe_local_analysis(native)())
    assert originally_raised(caught.value) is error
    receipt = collector.finish()
    assert receipt["work"]["asset"][status] == {"count": 1, "bytes": 1}
    assert receipt["work"]["asset"]["not_started"] == {"count": 1, "bytes": 2}
    assert "private native error" not in json.dumps(receipt)


def test_normal_return_with_unresolved_work_is_partial_not_success():
    asset = _asset()

    async def native():
        hooks.record_local_asset(asset, "admitted")
        hooks.record_local_asset(asset, "started")

    _, receipt = _run(native)
    assert receipt["work"]["asset"]["partial"] == {"count": 1, "bytes": 3}
    assert "incomplete_instrumentation" in receipt["invalid_reasons"]


def test_normal_return_with_only_unstarted_admission_is_incomplete():
    async def native():
        hooks.record_local_asset(_asset(), "admitted")

    _, receipt = _run(native)
    assert receipt["work"]["asset"]["not_started"] == {"count": 1, "bytes": 3}
    assert receipt["work"]["asset"]["partial"] == {"count": 0, "bytes": 0}
    assert "incomplete_instrumentation" in receipt["invalid_reasons"]


def test_degradation_stays_pending_and_promotes_completed_to_partial():
    asset = _asset()

    async def native():
        hooks.record_local_asset(asset, "admitted")
        hooks.record_local_asset(asset, "degraded")
        assert id(asset) in hooks._local_observation.get().pending
        hooks.record_local_asset(asset, "completed")

    _, receipt = _run(native)
    assert receipt["work"]["asset"]["partial"] == {"count": 1, "bytes": 3}
    assert receipt["work"]["asset"]["completed"] == {"count": 0, "bytes": 0}


def test_identity_uses_actual_helpers_and_never_exports_raw_metadata(monkeypatch):
    from bundleInspector.core import resume_policy

    calls = []
    engine = "a" * 64
    raw = {"auth": {"token": "private-config-secret"}, "output": {"path": "C:/private/out"}}
    config = SimpleNamespace(job_id="private-job-name", resume=False, to_dict=lambda: raw)
    monkeypatch.setattr(
        resume_policy, "_analysis_engine_fingerprint", lambda: calls.append("engine") or engine
    )
    monkeypatch.setattr(
        hooks.importlib.metadata,
        "distributions",
        lambda: [
            SimpleNamespace(metadata={"Name": "private-package"}, version="9.8.7-private"),
        ],
    )
    collector = PerformanceCollector()
    with activate_collector(collector):
        hooks.bind_local_identity(config, "composite-resume-signature")
    receipt = collector.finish()
    metadata = receipt["metadata"]
    expected = hashlib.sha256(
        json.dumps(raw, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()
    assert calls == ["engine"]
    assert metadata["engine_revision"] == engine
    assert metadata["config_fingerprint"] == expected
    assert metadata["cache_mode"] == "non-resume"
    assert metadata["workload_id"] != "composite-resume-signature"
    for private in ("private-config-secret", "C:/private/out", "private-package", "9.8.7-private"):
        assert private not in json.dumps(receipt)


def test_manifest_is_order_independent_and_bound_to_admitted_actual_buffers():
    def capture(rows, normalize=False):
        assets = [_asset(content, url) for content, url in rows]

        async def native():
            for asset in assets:
                hooks.record_local_asset(asset, "admitted")
                hooks.record_local_asset(asset, "started")
            if normalize:
                assets[0].content = b"normalized after admission"
            hooks.finalize_local_assets()
            assert hooks._local_observation.get().digest_rows == []
            for asset in assets:
                hooks.record_local_asset(asset, "completed")

        return _run(native)[1]["metadata"]["workload_manifest_digest"]

    rows = [(b"one", "file:///private/a.js"), (b"two", "file:///private/b.js")]
    baseline = capture(rows)
    assert baseline == capture(list(reversed(rows)))
    assert baseline == capture(rows, normalize=True)
    assert baseline != capture([(b"changed", rows[0][1]), rows[1]])


def test_early_resume_without_admission_leaves_manifest_unobserved():
    sentinel = object()

    async def native():
        hooks.finalize_local_assets()
        return sentinel

    result, receipt = _run(native)
    assert result is sentinel
    assert receipt["metadata"]["workload_manifest_digest"] is None
    assert receipt["work"]["asset"]["admitted"] == {"count": 0, "bytes": 0}


def test_stage_cleanup_ignores_parse_and_preserves_cancellation():
    error = asyncio.CancelledError()
    collector = PerformanceCollector()

    async def native():
        hooks.record_local_stage("Normalize")
        hooks.record_local_stage("Normalize", completed=True)
        hooks.record_local_stage("Parse")
        hooks.record_local_stage("Analyze")
        raise error

    with activate_collector(collector), pytest.raises(asyncio.CancelledError) as caught:
        asyncio.run(hooks.observe_local_analysis(native)())
    assert originally_raised(caught.value) is error
    receipt = collector.finish()
    assert receipt["phases"]["normalize"]["completed"] == 1
    assert receipt["phases"]["analyze"]["cancelled"] == 1
    assert receipt["phases"]["parse"] is None
    assert receipt["active_span_count"] == 0


def test_telemetry_exceptions_do_not_replace_native_failure(monkeypatch):
    collector = PerformanceCollector()
    error = ValueError("native-private")

    def fail(*_args, **_kwargs):
        raise RuntimeError("telemetry-private")

    monkeypatch.setattr(collector, "work", fail)

    async def native():
        hooks.record_local_asset(_asset(), "admitted")
        raise error

    with activate_collector(collector), pytest.raises(ValueError) as caught:
        asyncio.run(hooks.observe_local_analysis(native)())
    assert originally_raised(caught.value) is error
    receipt = collector.finish()
    assert "incomplete_instrumentation" in receipt["invalid_reasons"]
    assert "telemetry-private" not in json.dumps(receipt)


def test_checkpoint_generation_is_published_after_durable_return_only():
    async def native():
        collector = hooks.current_collector()
        hooks.record_local_checkpoint(4)
        with hooks.observe_local_checkpoint(5):
            assert collector._checkpoint == 4
        assert collector._checkpoint == 5

    _, receipt = _run(native)
    assert receipt["checkpoint_generation"] == 5
    assert receipt["phases"]["checkpoint"]["completed"] == 1
    assert "checkpoint_unobserved" not in receipt["invalid_reasons"]


@pytest.mark.parametrize("generation", [None, 4])
@pytest.mark.parametrize("error", [RuntimeError("private-write"), asyncio.CancelledError()])
def test_failed_checkpoint_preserves_last_durable_generation_and_exception(generation, error):
    collector = PerformanceCollector()

    async def native():
        hooks.record_local_checkpoint(generation)
        with hooks.observe_local_checkpoint(5):
            raise error

    with activate_collector(collector), pytest.raises(type(error)) as caught:
        asyncio.run(hooks.observe_local_analysis(native)())
    assert originally_raised(caught.value) is error
    receipt = collector.finish()
    assert receipt["checkpoint_generation"] == generation
    status = "cancelled" if isinstance(error, asyncio.CancelledError) else "failed"
    assert receipt["phases"]["checkpoint"][status] == 1
    assert receipt["active_span_count"] == 0
    assert "private-write" not in json.dumps(receipt)


def test_legacy_checkpoint_write_is_timed_without_inventing_generation():
    async def native():
        with hooks.observe_local_checkpoint(None):
            pass

    _, receipt = _run(native)
    assert receipt["checkpoint_generation"] is None
    assert receipt["phases"]["checkpoint"]["completed"] == 1
    assert "checkpoint_unobserved" in receipt["invalid_reasons"]


@pytest.mark.parametrize("operation", ["start_span", "end_span", "checkpoint"])
def test_checkpoint_telemetry_failure_preserves_success_and_native_failure(monkeypatch, operation):
    collector = PerformanceCollector()
    sentinel = object()
    error = RuntimeError("private-native-write")

    def fail(*args, **kwargs):
        raise KeyboardInterrupt("private-telemetry")

    monkeypatch.setattr(collector, operation, fail)

    async def native():
        with hooks.observe_local_checkpoint(1):
            pass
        with pytest.raises(RuntimeError) as caught:
            with hooks.observe_local_checkpoint(2):
                raise error
        assert originally_raised(caught.value) is error
        return sentinel

    result, receipt = _run(native, collector)
    assert result is sentinel
    assert "incomplete_instrumentation" in receipt["invalid_reasons"]
    assert "private-" not in json.dumps(receipt)
