import hashlib

import pytest

import bundleInspector.core.orchestrator as orchestrator_module
from bundleInspector.config import Config
from bundleInspector.core.asset_analysis import analyze_asset_task_with_telemetry, init_worker
from bundleInspector.core.asset_executor import run_configured_asset_slots
from bundleInspector.core.performance_metrics import PerformanceCollector, activate_collector
from bundleInspector.storage.models import JSAsset


def _asset(index):
    content = f'fetch("/local-fixture-{index}");'.encode()
    return JSAsset(
        id=f"asset-{index}",
        url=f"file:///fixture-{index}.js",
        content=content,
        content_hash=hashlib.sha256(content).hexdigest(),
        size=len(content),
    )


@pytest.mark.asyncio
async def test_adapter_reuses_native_result_and_observer_contract(tmp_path):
    config = Config(cache_dir=tmp_path, performance={"execution": "isolated", "workers": 2})
    collector = PerformanceCollector()
    with activate_collector(collector):
        results = await run_configured_asset_slots(
            analyze_asset_task_with_telemetry,
            [(index, _asset(index), None, None, config) for index in range(2)],
            config=config,
            initializer=init_worker,
            initargs=(config,),
        )
    assert all(type(result) is tuple and len(result) == 9 for result in results)
    assert [result[0] for result in results] == [0, 1]
    assert all(result[1] and result[5] for result in results)
    receipt = collector.finish()
    assert receipt["worker_observations"]["received"] == 2
    assert receipt["worker_observations"]["call"]["count"] == 2
    assert receipt["worker_observations"]["initializer"]["count"] == 2


@pytest.mark.asyncio
async def test_orchestrator_opt_in_never_silently_falls_back_to_inline(tmp_path, monkeypatch):
    config = Config(cache_dir=tmp_path, performance={"execution": "isolated", "workers": 1})
    orchestrator = orchestrator_module.Orchestrator(config)

    def forbidden(*_args, **_kwargs):
        raise AssertionError("legacy batch/inline fallback was selected")

    monkeypatch.setattr(orchestrator_module, "_run_bounded_process_batches", forbidden)
    monkeypatch.setattr(orchestrator_module, "_parallel_workers", forbidden)
    monkeypatch.setattr(orchestrator.parser, "parse", forbidden)
    monkeypatch.setattr(orchestrator._analyzer, "analyze_asset_standalone", forbidden)
    findings = await orchestrator._stage_analyze([_asset(0), _asset(1)])
    assert {"/local-fixture-0", "/local-fixture-1"} <= {
        finding.extracted_value for finding in findings
    }


@pytest.mark.asyncio
async def test_orchestrator_preserves_typed_resource_failure(tmp_path):
    config = Config(
        cache_dir=tmp_path,
        performance={"execution": "isolated", "job_memory_mib": 1},
    )
    orchestrator = orchestrator_module.Orchestrator(config)
    assert len(await orchestrator._stage_analyze([_asset(0)])) == 0
    assert "asset_memory_admission_limit" in {
        issue.code for issue in orchestrator._completeness_issues
    }
    assert "normalize" in orchestrator._retry_barriers
