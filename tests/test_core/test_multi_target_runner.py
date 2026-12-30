"""F01 §8 and §10: a multi-target scan runs one sub-job per target, then stores one report."""

from __future__ import annotations

import asyncio
import hashlib
import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from bundleInspector.config import Config, CredentialSet
from bundleInspector.core import execution_policy
from bundleInspector.core.multi_target import (
    MANIFEST_NAME,
    MAX_PARENT_JOB_ID_CHARS,
    MultiTargetRunner,
    config_signature,
    sub_job_config,
    sub_job_id,
    validate_parent_job_id,
)
from bundleInspector.core.orchestrator import BundleInspector
from bundleInspector.core.rate_limiter import AdaptiveRateLimiter
from bundleInspector.core.report_finalizer import (
    MULTI_TARGET_TARGET_FAILED_CODE,
    finalize_report,
    is_canonical_report,
)
from bundleInspector.core.targets import TargetPlan, TargetSpec, build_targets
from bundleInspector.core.terminal_analysis import (
    reconstruct_terminal_report,
    terminal_source_references,
)
from bundleInspector.storage.artifact_store import ExistingArtifactReader
from bundleInspector.storage.checkpoint_snapshot import read_authenticated_checkpoint_snapshot
from bundleInspector.storage.job_repository import JobRepository
from bundleInspector.storage.models import (
    AssetProvenance,
    Category,
    Confidence,
    Evidence,
    Finding,
    JSAsset,
    Report,
    Severity,
    TerminalAnalysisPublicationSnapshotV1,
)
from bundleInspector.storage.report_source_reader import existing_report_source_reader

_SHARED_URL = "https://cdn.example/shared.js"
_SHARED_BODY = b"var shared = 'AKIAEXAMPLEKEY000001';\n"


def _asset(url: str, body: bytes, page: str, *, first_party: bool) -> JSAsset:
    return JSAsset(
        url=url,
        content=body,
        content_hash=hashlib.sha256(body).hexdigest(),
        size=len(body),
        load_context=page,
        initiator=page,
        is_first_party=first_party,
        provenance=[AssetProvenance(url=url, initiator=page, load_context=page)],
    )


def _site_report(urls: list[str], job_id: str) -> Report:
    page = urls[0]
    own = f"var key{job_id[-4:]} = 'secret';\n".encode()
    own_url = page.rstrip("/") + "/app.js"
    assets = [_asset(own_url, own, page, first_party=True),
              _asset(_SHARED_URL, _SHARED_BODY, page, first_party=False)]
    report = Report(
        job_id=job_id,
        seed_urls=list(urls),
        assets=assets,
        findings=[
            Finding(
                rule_id="aws-access-key", category=Category.SECRET, severity=Severity.HIGH,
                confidence=Confidence.HIGH, title="key", extracted_value="AKIAEXAMPLEKEY000001",
                value_type="aws_access_key",
                evidence=Evidence(file_url=_SHARED_URL, file_hash=assets[1].content_hash, line=1),
            ),
        ],
    )
    finalize_report(report)
    report.compute_summary()
    return report


class _Recorder:
    """Stands in for the pipeline: records each sub-job's inputs and returns a report."""

    def __init__(self, *, fail: set[str] | None = None, gate: asyncio.Event | None = None) -> None:
        self.calls: list[dict[str, Any]] = []
        self.fail = fail or set()
        self.gate = gate
        self.running = 0
        self.peak = 0

    def factory(self) -> Callable[[Config, TargetSpec], BundleInspector]:
        recorder = self

        class _Inspector(BundleInspector):
            async def scan(
                self, urls: list[str], *, retain_asset_bodies: bool = True,
                rate_limiter: AdaptiveRateLimiter | None = None,
            ) -> Report:
                recorder.running += 1
                recorder.peak = max(recorder.peak, recorder.running)
                recorder.calls.append({
                    "job_id": self.config.job_id, "urls": urls, "limiter": rate_limiter,
                    "scope": list(self.config.scope.allowed_domains),
                    "excluded": list(self.config.crawler.excluded_page_hosts),
                    "per_origin": dict(self.config.auth.per_origin),
                    "resume": self.config.resume,
                })
                try:
                    if recorder.gate is not None:
                        await asyncio.wait_for(recorder.gate.wait(), 5)
                    await asyncio.sleep(0)
                    if urls[0] in recorder.fail:
                        raise RuntimeError("connection refused")
                    assert self.config.job_id is not None
                    return _site_report(urls, self.config.job_id)
                finally:
                    recorder.running -= 1

        return lambda config, _spec: _Inspector(config)


async def _until(condition: Callable[[], bool]) -> None:
    """Wait for the runner (whose storage work runs in threads) to reach ``condition``."""
    for _ in range(500):
        if condition():
            return
        await asyncio.sleep(0.01)
    raise AssertionError("the runner never reached the expected state")


def _config(tmp_path: Path, **updates: Any) -> Config:
    config = Config(cache_dir=tmp_path / "cache", job_id="parent")
    config.crawler.use_headless = False
    config.scope.allowed_domains = ["*.partner.example"]
    for key, value in updates.items():
        setattr(config, key, value)
    return config


def _plan() -> TargetPlan:
    return build_targets([
        "https://alpha.example/admin", "https://beta.example/", "https://alpha.example/",
    ])


async def test_each_target_runs_as_its_own_sub_job(tmp_path: Path) -> None:
    recorder = _Recorder()
    plan = _plan()
    report = await MultiTargetRunner(
        plan, _config(tmp_path), inspector_factory=recorder.factory(),
    ).run()
    alpha, beta = plan.targets
    assert [call["job_id"] for call in recorder.calls] == [
        f"parent--{alpha.id}", f"parent--{beta.id}",
    ]
    # Entries are handed over sorted (F01 §10), scope keeps only the user's patterns, and the
    # crawl of one target never follows links into the other.
    assert recorder.calls[0]["urls"] == ["https://alpha.example/", "https://alpha.example/admin"]
    assert recorder.calls[0]["scope"] == ["*.partner.example"]
    assert recorder.calls[0]["excluded"] == ["beta.example"]
    assert recorder.calls[1]["excluded"] == ["alpha.example"]
    limiters = {id(call["limiter"]) for call in recorder.calls}
    assert len(limiters) == 1 and isinstance(recorder.calls[0]["limiter"], AdaptiveRateLimiter)
    assert [target.status for target in report.targets] == ["complete", "complete"]
    assert [target.sub_job_id for target in report.targets] == [
        sub_job_id("parent", alpha.id), sub_job_id("parent", beta.id),
    ]
    (shared,) = report.findings
    assert shared.target_ids == sorted([alpha.id, beta.id])


async def test_a_failed_target_does_not_change_the_others(tmp_path: Path) -> None:
    plan = _plan()
    baseline = await MultiTargetRunner(
        plan, _config(tmp_path, job_id="base"), inspector_factory=_Recorder().factory(),
    ).run()
    recorder = _Recorder(fail={"https://beta.example/"})
    report = await MultiTargetRunner(
        plan, _config(tmp_path, job_id="broken"), inspector_factory=recorder.factory(),
    ).run()
    alpha, beta = plan.targets
    assert [target.status for target in report.targets] == ["complete", "failed"]
    assert report.targets[1].status_reason == "sub_job_failed:RuntimeError"
    assert [(i.code, i.details["target_id"]) for i in report.completeness.issues] == [
        (MULTI_TARGET_TARGET_FAILED_CODE, beta.id),
    ]
    alpha_assets = [asset.url for asset in report.assets]
    assert alpha_assets == [asset.url for asset in baseline.assets if alpha.id in asset.target_ids]
    assert [finding.target_ids for finding in report.findings] == [[alpha.id]]


async def test_targets_run_concurrently_up_to_the_limit(tmp_path: Path) -> None:
    gate = asyncio.Event()
    recorder = _Recorder(gate=gate)
    plan = build_targets([f"https://site{index}.example/" for index in range(4)])
    runner = MultiTargetRunner(
        plan, _config(tmp_path), concurrency=2, inspector_factory=recorder.factory(),
    )
    task = asyncio.create_task(runner.run())
    await _until(lambda: recorder.running == 2)
    await asyncio.sleep(0.05)
    assert recorder.running == 2
    gate.set()
    report = await task
    assert recorder.peak == 2
    assert [target.label for target in report.targets] == [
        f"site{index}.example" for index in range(4)
    ]


async def test_concurrent_targets_share_the_automatic_workers(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(execution_policy, "effective_cpu_count", lambda: 8)
    seen: list[int] = []
    native = _Recorder().factory()

    def factory(config: Config, spec: TargetSpec) -> Any:
        seen.append(execution_policy.automatic_worker_count())
        return native(config, spec)

    plan = build_targets([f"https://site{index}.example/" for index in range(3)])
    for concurrency, workers in ((1, 4), (2, 2), (8, 1)):
        seen.clear()
        await MultiTargetRunner(
            plan, _config(tmp_path / str(concurrency)), concurrency=concurrency, inspector_factory=factory,
        ).run()
        assert seen == [workers] * 3
    assert execution_policy.automatic_worker_count() == 4


async def test_the_parent_job_stores_a_publishable_report(tmp_path: Path) -> None:
    config = _config(tmp_path)
    plan = _plan()
    report = await MultiTargetRunner(plan, config, inspector_factory=_Recorder().factory()).run()
    assert is_canonical_report(report)
    stored = await JobRepository(config.cache_dir).get_report("parent", "local")
    assert stored is not None and stored.id == report.id
    assert [target.id for target in stored.targets] == [target.id for target in plan.targets]
    snapshot = read_authenticated_checkpoint_snapshot(config.cache_dir, "parent")
    terminal = snapshot.checkpoint.terminal_analysis_snapshot
    assert isinstance(terminal, TerminalAnalysisPublicationSnapshotV1)
    assert len(terminal.targets) == 2
    reconstructed = reconstruct_terminal_report(terminal)
    reader = existing_report_source_reader(
        reconstructed,
        ExistingArtifactReader(config.cache_dir / "parent" / "artifacts", storage_root=config.cache_dir),
        source_references=terminal_source_references(terminal),
    )
    reader.validate_sources()
    reader.clear_cache()


async def test_the_manifest_records_each_target_and_drives_resume(tmp_path: Path) -> None:
    config = _config(tmp_path)
    plan = build_targets(["https://alpha.example/", "https://beta.example/", "not a url"])
    await MultiTargetRunner(plan, config, inspector_factory=_Recorder(
        fail={"https://beta.example/"},
    ).factory()).run()
    manifest = json.loads((config.cache_dir / "parent" / MANIFEST_NAME).read_text("utf-8"))
    alpha, beta, blocked = plan.targets
    assert manifest["version"] == 1 and manifest["status"] == "complete"
    assert [(item["id"], item["status"]) for item in manifest["targets"]] == [
        (alpha.id, "complete"), (beta.id, "failed"), (blocked.id, "blocked"),
    ]
    assert manifest["targets"][0]["config_signature"] == config_signature(
        sub_job_config(config, plan, alpha, parent_job_id="parent"), alpha,
    )

    # Resume the same input: every recorded target resumes its own sub-job, whose unchanged
    # resume path reuses only a complete stored report and otherwise continues from its
    # checkpoint (the CLI fixture test pins that against the real pipeline).
    config.resume = True
    retried = _Recorder()
    await MultiTargetRunner(plan, config, inspector_factory=retried.factory()).run()
    assert {call["job_id"]: call["resume"] for call in retried.calls} == {
        sub_job_id("parent", alpha.id): True, sub_job_id("parent", beta.id): True,
    }

    # Resume with the entries reordered and one target added.
    resumed = _Recorder()
    again = build_targets([
        "https://beta.example/", "https://alpha.example/", "https://gamma.example/",
    ])
    await MultiTargetRunner(again, config, inspector_factory=resumed.factory()).run()
    by_job = {call["job_id"]: call["resume"] for call in resumed.calls}
    gamma = again.targets[2]
    # gamma is new, and its arrival changes the others' crawl boundary (excluded hosts):
    # their stored state no longer matches, so nothing is resumed from a different crawl.
    assert by_job[sub_job_id("parent", gamma.id)] is False
    assert by_job[sub_job_id("parent", alpha.id)] is False

    # The same input again: every recorded target resumes.
    resumed_again = _Recorder()
    await MultiTargetRunner(again, config, inspector_factory=resumed_again.factory()).run()
    assert all(call["resume"] for call in resumed_again.calls)


async def test_an_interrupted_run_leaves_a_partial_manifest(tmp_path: Path) -> None:
    gate = asyncio.Event()
    config = _config(tmp_path)
    recorder = _Recorder(gate=gate)
    runner = MultiTargetRunner(_plan(), config, inspector_factory=recorder.factory())
    task = asyncio.create_task(runner.run())
    await _until(lambda: recorder.running == 1)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    manifest = json.loads((config.cache_dir / "parent" / MANIFEST_NAME).read_text("utf-8"))
    assert manifest["status"] == "partial"
    assert {item["status"] for item in manifest["targets"]} == {"pending"}

    # `--resume` continues every interrupted target from its own sub-job checkpoint.
    config.resume = True
    resumed = _Recorder()
    await MultiTargetRunner(_plan(), config, inspector_factory=resumed.factory()).run()
    assert [call["resume"] for call in resumed.calls] == [True, True]


def test_a_targets_own_credentials_reach_only_its_sub_job() -> None:
    document = {"targets": [
        {"urls": ["https://alpha.example/"], "auth": {"cookies": {"sid": "A"}}},
        {"urls": ["https://beta.example/"]},
    ]}
    from bundleInspector.core.targets import parse_targets_content

    plan = build_targets([], parse_targets_content(
        json.dumps(document).encode(), source="t", suffix=".json",
    ))
    config = Config()
    config.auth.per_origin = {"https://beta.example": CredentialSet(cookies={"sid": "B"})}
    alpha, beta = plan.targets
    alpha_config = sub_job_config(config, plan, alpha, parent_job_id="p")
    beta_config = sub_job_config(config, plan, beta, parent_job_id="p")
    assert alpha_config.auth.per_origin["https://alpha.example"].cookies == {"sid": "A"}
    assert "https://alpha.example" not in beta_config.auth.per_origin
    assert beta_config.auth.per_origin["https://beta.example"].cookies == {"sid": "B"}
    assert config.auth.per_origin.keys() == {"https://beta.example"}


def test_two_hundred_targets_each_keep_their_own_first_party_scope() -> None:
    # G4: one union job would need 400 scope patterns and drop the overflow from first-party
    # status; each sub-job's scope holds only its own seed domains.
    from bundleInspector.collector.scope import ScopePolicy

    plan = build_targets([f"https://site{index}.example/" for index in range(200)])
    config = Config()
    for spec in plan.targets:
        sub = sub_job_config(config, plan, spec, parent_job_id="p")
        for url in spec.entry_urls:
            sub.scope.add_seed_domain(url)
        policy = ScopePolicy(sub.scope)
        assert policy.is_first_party(spec.entry_urls[0] + "main.js")


def test_the_parent_job_id_leaves_room_for_every_sub_job_id() -> None:
    assert validate_parent_job_id("p" * MAX_PARENT_JOB_ID_CHARS)
    with pytest.raises(ValueError, match="at most"):
        validate_parent_job_id("p" * (MAX_PARENT_JOB_ID_CHARS + 1))
    with pytest.raises(ValueError, match="portable"):
        validate_parent_job_id("Parent")
    assert len(sub_job_id("p" * MAX_PARENT_JOB_ID_CHARS, "t-" + "0" * 12)) == 128
    with pytest.raises(ValueError, match="concurrency"):
        MultiTargetRunner(_plan(), Config(), concurrency=9)
