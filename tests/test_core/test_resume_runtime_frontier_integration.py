from __future__ import annotations

from typing import Any
from unittest.mock import AsyncMock, MagicMock

import pytest
from playwright.async_api import Page

import bundleInspector.collector.headless as headless_module
import bundleInspector.core.orchestrator as orchestrator_module
from bundleInspector.collector.headless import HeadlessCollector
from bundleInspector.collector.scope import ScopePolicy
from bundleInspector.config import Config, CrawlerConfig, ParserConfig, ScopeConfig
from bundleInspector.core.orchestrator import Orchestrator
from bundleInspector.core.progress import PipelineStage
from bundleInspector.core.runtime_observation import runtime_observation_marker
from bundleInspector.mcp_server.contract import AnalysisKind
from bundleInspector.mcp_server.privileged import PrivilegedAnalysisProjector
from bundleInspector.storage.models import (
    Category,
    Confidence,
    Evidence,
    Finding,
    Severity,
)


def _scope() -> ScopePolicy:
    return ScopePolicy(ScopeConfig(allowed_domains=["example.com"]))


def _endpoint(value: str) -> Finding:
    return Finding(
        rule_id="endpoint-detector",
        category=Category.ENDPOINT,
        severity=Severity.INFO,
        confidence=Confidence.HIGH,
        title="Endpoint",
        evidence=Evidence(
            file_url="https://example.com/app.js",
            file_hash="a" * 64,
            line=1,
        ),
        extracted_value=value,
        value_type="api_endpoint",
        metadata={"method": "GET"},
    )


def _resume_config(tmp_path: Any, job_id: str) -> Config:
    return Config(
        cache_dir=tmp_path,
        job_id=job_id,
        resume=True,
        crawler=CrawlerConfig(
            max_depth=0,
            use_headless=True,
            max_retries=0,
            rate_limit=0,
        ),
        parser=ParserConfig(beautify=False, resolve_sourcemaps=False),
    )


@pytest.mark.asyncio
async def test_completed_checkpoint_resume_preserves_runtime_evidence_and_mcp_availability(
    tmp_path: Any,
) -> None:
    seed = "https://example.com"
    config = _resume_config(tmp_path, "runtime-resume")
    initial = Orchestrator(config)
    initial._observed_requests = {("GET", "https://example.com/api/live")}
    initial._observed_websockets = {"wss://example.com/socket"}
    initial._runtime_observation_state = "collected"
    findings = [_endpoint("/api/live"), _endpoint("/api/dormant")]
    await initial._store_checkpoint(
        PipelineStage.ANALYZE,
        [seed],
        findings=findings,
    )

    resumed = Orchestrator(_resume_config(tmp_path, "runtime-resume"))
    report = await resumed.run([seed])

    marker = runtime_observation_marker(report)
    assert marker is not None
    assert marker["state"] == "collected"
    assert marker["observed_request_count"] == 1
    by_value = {finding.extracted_value: finding for finding in report.findings}
    assert by_value["/api/live"].metadata["observed_at_runtime"] is True
    assert "dormant_endpoint" in by_value["/api/dormant"].tags
    assert (
        by_value["wss://example.com/socket"].metadata["observed_at_runtime"]
        is True
    )
    assert by_value["wss://example.com/socket"].metadata["transport"] == "websocket"

    manifest = PrivilegedAnalysisProjector(b"k" * 32).build_manifest(
        report,
        analysis_kind=AnalysisKind.REMOTE,
        raw_analysis_key=report.id,
    )
    runtime = next(
        feature
        for feature in manifest.feature_availability
        if feature.feature == "runtime_observation"
    )
    assert runtime.state.value == "available"


def test_runtime_checkpoint_state_is_validated_bounded_and_degrades_closed(
    tmp_path: Any,
) -> None:
    orchestrator = Orchestrator(_resume_config(tmp_path, "runtime-bounds"))
    raw_requests: list[Any] = [
        {"method": "get", "url": f"https://example.com/api/{index}"}
        for index in range(orchestrator_module._MAX_CHECKPOINT_RUNTIME_REQUESTS + 2)
    ]
    raw_requests[0] = {"method": "GET\r\nX-Evil", "url": "file:///etc/passwd"}
    orchestrator._restore_runtime_checkpoint_state(
        {
            orchestrator_module._RUNTIME_CHECKPOINT_KEY: {
                "version": orchestrator_module._RUNTIME_CHECKPOINT_VERSION,
                "state": "collected",
                "observed_requests": raw_requests,
                "observed_websockets": [
                    "wss://example.com/live",
                    "javascript:alert(1)",
                    "wss://" + ("x" * 9000),
                ],
            }
        }
    )

    assert len(orchestrator._observed_requests) == (
        orchestrator_module._MAX_CHECKPOINT_RUNTIME_REQUESTS
    )
    assert orchestrator._observed_websockets == {"wss://example.com/live"}
    assert orchestrator._runtime_observation_state == "partial"
    serialized = orchestrator._build_runtime_checkpoint_state()
    assert len(serialized["observed_requests"]) <= (
        orchestrator_module._MAX_CHECKPOINT_RUNTIME_REQUESTS
    )
    assert all(
        item["url"].startswith(("http://", "https://"))
        for item in serialized["observed_requests"]
    )


class _CountingRuntimeList(list[Any]):
    def __init__(self, values: list[Any]) -> None:
        super().__init__(values)
        self.iterated = 0

    def __iter__(self):
        for value in super().__iter__():
            self.iterated += 1
            yield value


def test_runtime_checkpoint_decoder_does_not_fully_copy_adversarial_lists(
    tmp_path: Any,
) -> None:
    orchestrator = Orchestrator(_resume_config(tmp_path, "runtime-bounded-decode"))
    request_limit = orchestrator_module._MAX_CHECKPOINT_RUNTIME_REQUESTS
    websocket_limit = orchestrator_module._MAX_CHECKPOINT_RUNTIME_WEBSOCKETS
    requests = _CountingRuntimeList(
        [
            {"method": "GET", "url": f"https://example.com/api/{index}"}
            for index in range(request_limit + 97)
        ]
    )
    websockets = _CountingRuntimeList(
        [
            f"wss://example.com/socket/{index}"
            for index in range(websocket_limit + 97)
        ]
    )

    decoded = orchestrator._decode_runtime_checkpoint_payload(
            {
                "version": orchestrator_module._RUNTIME_CHECKPOINT_VERSION,
                "observed_requests": requests,
                "observed_websockets": websockets,
            }
    )

    assert decoded.invalid is True
    assert decoded.overflow is True
    assert len(decoded.observed_requests) <= request_limit
    assert len(decoded.observed_websockets) <= websocket_limit
    assert requests.iterated <= request_limit + 1
    assert websockets.iterated <= websocket_limit + 1


@pytest.mark.asyncio
async def test_orchestrator_harvests_extension_runtime_iterables_with_bounded_work(
    tmp_path: Any,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    limit = orchestrator_module._MAX_CHECKPOINT_RUNTIME_REQUESTS
    observed = _CountingRuntimeList(
        [
            ("GET", f"https://example.com/extension/{index}")
            for index in range(limit + 97)
        ]
    )
    websocket_limit = orchestrator_module._MAX_CHECKPOINT_RUNTIME_WEBSOCKETS
    observed_websockets = _CountingRuntimeList(
        [
            f"wss://example.com/extension/{index}"
            for index in range(websocket_limit + 97)
        ]
    )

    class ExtensionHeadlessCollector(_EmptyPhaseCollector):
        def __init__(self, *_args: Any, **_kwargs: Any) -> None:
            super().__init__()
            self.observed_requests = observed
            self.observed_websockets = observed_websockets

    monkeypatch.setattr(orchestrator_module, "StaticCollector", _EmptyPhaseCollector)
    monkeypatch.setattr(orchestrator_module, "ManifestCollector", _EmptyPhaseCollector)
    monkeypatch.setattr(
        orchestrator_module,
        "HeadlessCollector",
        ExtensionHeadlessCollector,
    )
    monkeypatch.setattr(
        orchestrator_module,
        "is_url_safe",
        lambda *_args, **_kwargs: (True, "OK"),
    )
    orchestrator = Orchestrator(_resume_config(tmp_path, "runtime-extension-bound"))

    await orchestrator._crawl_url("https://example.com")

    assert observed.iterated <= limit + 1
    assert observed_websockets.iterated <= websocket_limit + 1
    assert len(orchestrator._observed_requests) == limit
    assert len(orchestrator._observed_websockets) == websocket_limit
    assert orchestrator._runtime_observation_state == "partial"


class _CountingEvidenceMap(dict[str, Any]):
    def __init__(self, values: dict[str, Any]) -> None:
        super().__init__(values)
        self.iterated = 0

    def items(self):
        for item in super().items():
            self.iterated += 1
            yield item


@pytest.mark.asyncio
async def test_orchestrator_harvests_extension_evidence_maps_and_facts_with_bounded_work(
    tmp_path: Any,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    websocket_limit = orchestrator_module._MAX_CHECKPOINT_RUNTIME_WEBSOCKETS
    repeated_facts = _CountingRuntimeList(["request_sent"] * 100)
    websocket_evidence = _CountingEvidenceMap(
        {
            "wss://example.com/extension/repeated": repeated_facts,
            **{
                f"wss://example.com/extension/{index}": frozenset(
                    {"request_sent", "handshake_confirmed"}
                )
                for index in range(websocket_limit + 97)
            },
        }
    )

    class ExtensionHeadlessCollector(_EmptyPhaseCollector):
        def __init__(self, *_args: Any, **_kwargs: Any) -> None:
            super().__init__()
            self.observed_requests: set[tuple[str, str]] = set()
            self.runtime_request_evidence: dict[tuple[str, str], frozenset[str]] = {}
            self.dispatched_requests: set[tuple[str, str]] = set()
            self.observed_websockets: set[str] = set()
            self.websocket_evidence = websocket_evidence
            self.dispatched_websockets: set[str] = set()

    monkeypatch.setattr(orchestrator_module, "StaticCollector", _EmptyPhaseCollector)
    monkeypatch.setattr(orchestrator_module, "ManifestCollector", _EmptyPhaseCollector)
    monkeypatch.setattr(
        orchestrator_module,
        "HeadlessCollector",
        ExtensionHeadlessCollector,
    )
    monkeypatch.setattr(
        orchestrator_module,
        "is_url_safe",
        lambda *_args, **_kwargs: (True, "OK"),
    )
    orchestrator = Orchestrator(_resume_config(tmp_path, "runtime-map-bound"))

    await orchestrator._crawl_url("https://example.com")

    assert websocket_evidence.iterated <= websocket_limit + 1
    assert repeated_facts.iterated <= 6
    issue_codes = {issue.code for issue in orchestrator._completeness_issues}
    assert "collector_telemetry_invalid" in issue_codes
    assert "headless_runtime_observation_limit" in issue_codes
    assert "headless_crawl_failed" not in issue_codes


@pytest.mark.asyncio
async def test_hostile_optional_runtime_telemetry_is_isolated_from_successful_phase(
    tmp_path: Any,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    identity = ("GET", "https://example.com/api/retained")

    class HostileTelemetryHeadlessCollector(_EmptyPhaseCollector):
        def __init__(self, *_args: Any, **_kwargs: Any) -> None:
            super().__init__()
            self.observed_requests = {identity}
            self.dispatched_requests = {identity}
            self.observed_websockets: set[str] = set()
            self.dispatched_websockets: set[str] = set()

        @property
        def runtime_request_evidence(self) -> Any:
            raise RuntimeError("hostile optional telemetry")

    monkeypatch.setattr(orchestrator_module, "StaticCollector", _EmptyPhaseCollector)
    monkeypatch.setattr(orchestrator_module, "ManifestCollector", _EmptyPhaseCollector)
    monkeypatch.setattr(
        orchestrator_module,
        "HeadlessCollector",
        HostileTelemetryHeadlessCollector,
    )
    monkeypatch.setattr(
        orchestrator_module,
        "is_url_safe",
        lambda *_args, **_kwargs: (True, "OK"),
    )
    orchestrator = Orchestrator(_resume_config(tmp_path, "runtime-hostile-property"))

    await orchestrator._crawl_url("https://example.com")

    assert identity in orchestrator._observed_requests
    issue_codes = {issue.code for issue in orchestrator._completeness_issues}
    assert "collector_telemetry_invalid" in issue_codes
    assert "headless_crawl_failed" not in issue_codes
    assert orchestrator._runtime_observation_state == "partial"


def test_runtime_checkpoint_merge_has_one_global_cap_across_disjoint_batches(
    tmp_path: Any,
) -> None:
    orchestrator = Orchestrator(_resume_config(tmp_path, "runtime-global-cap"))
    request_limit = orchestrator_module._MAX_CHECKPOINT_RUNTIME_REQUESTS
    websocket_limit = orchestrator_module._MAX_CHECKPOINT_RUNTIME_WEBSOCKETS

    for batch in range(3):
        orchestrator._merge_runtime_checkpoint_evidence(
            {
                orchestrator_module._RUNTIME_CHECKPOINT_KEY: {
                    "version": orchestrator_module._RUNTIME_CHECKPOINT_VERSION,
                    "observed_requests": [
                        {
                            "method": "GET",
                            "url": f"https://example.com/batch/{batch}/{index}",
                        }
                        for index in range(request_limit)
                    ],
                    "observed_websockets": [
                        f"wss://example.com/batch/{batch}/{index}"
                        for index in range(websocket_limit)
                    ],
                }
            }
        )

    assert len(orchestrator._observed_requests) == request_limit
    assert len(orchestrator._observed_websockets) == websocket_limit
    assert orchestrator._runtime_observation_state == "partial"
    serialized = orchestrator._build_runtime_checkpoint_state()
    assert len(serialized["observed_requests"]) == request_limit
    assert len(serialized["observed_websockets"]) == websocket_limit
    assert serialized["truncated"] is True

    issues = [
        issue
        for issue in orchestrator._completeness_issues
        if issue.code == "headless_runtime_observation_limit"
    ]
    assert len(issues) == 1
    assert issues[0].affected_count >= 1
    assert "example.com" not in repr(issues[0].details).lower()


def test_runtime_checkpoint_overflow_is_monotonic_across_resume_round_trips(
    tmp_path: Any,
) -> None:
    limit = orchestrator_module._MAX_CHECKPOINT_RUNTIME_REQUESTS
    payload = {
        "version": orchestrator_module._RUNTIME_CHECKPOINT_VERSION,
        "state": "collected",
        "observed_requests": [
            {"method": "GET", "url": f"https://example.com/api/{index}"}
            for index in range(limit)
        ],
        "observed_websockets": [],
        "truncated": True,
    }

    first = Orchestrator(_resume_config(tmp_path, "runtime-overflow-first"))
    first._restore_runtime_checkpoint_state(
        {orchestrator_module._RUNTIME_CHECKPOINT_KEY: payload}
    )
    first_serialized = first._build_runtime_checkpoint_state()
    assert first._runtime_observation_state == "partial"
    assert first_serialized["state"] == "partial"
    assert first_serialized["truncated"] is True

    second = Orchestrator(_resume_config(tmp_path, "runtime-overflow-second"))
    second._restore_runtime_checkpoint_state(
        {orchestrator_module._RUNTIME_CHECKPOINT_KEY: first_serialized}
    )
    second_serialized = second._build_runtime_checkpoint_state()
    assert second._runtime_observation_state == "partial"
    assert second_serialized["state"] == "partial"
    assert second_serialized["truncated"] is True


def test_unknown_runtime_checkpoint_version_emits_monotonic_completeness_loss(
    tmp_path: Any,
) -> None:
    orchestrator = Orchestrator(_resume_config(tmp_path, "runtime-version-loss"))

    orchestrator._restore_runtime_checkpoint_state(
        {
            orchestrator_module._RUNTIME_CHECKPOINT_KEY: {
                "version": 999,
                "state": "collected",
                "observed_requests": [
                    {"method": "GET", "url": "https://example.com/untrusted"}
                ],
                "observed_websockets": [],
                "truncated": False,
            }
        }
    )

    assert orchestrator._observed_requests == set()
    assert orchestrator._runtime_observation_state == "partial"
    serialized = orchestrator._build_runtime_checkpoint_state()
    assert serialized["state"] == "partial"
    assert serialized["invalid"] is True
    assert serialized["truncated"] is False
    issues = [
        issue
        for issue in orchestrator._build_completeness().issues
        if issue.code == "collector_telemetry_invalid"
    ]
    assert len(issues) == 1
    assert "request_limit" not in issues[0].details
    assert "websocket_limit" not in issues[0].details
    assert "example.com" not in repr(issues[0].details)


def test_v2_decoder_joins_all_runtime_projection_fields(
    tmp_path: Any,
) -> None:
    orchestrator = Orchestrator(_resume_config(tmp_path, "runtime-v2-projections"))
    request = {"method": "GET", "url": "https://example.com/api/join"}
    websocket_url = "wss://example.com/socket/join"

    decoded = orchestrator._decode_runtime_checkpoint_payload(
        {
            "version": orchestrator_module._RUNTIME_CHECKPOINT_VERSION,
            "request_evidence": [
                {**request, "evidence": ["response_absent"]},
            ],
            "observed_requests": [
                {**request, "evidence": ["response_success"]},
            ],
            "dispatched_requests": [request],
            "blocked_requests": [request],
            "websocket_evidence": [
                {"url": websocket_url, "evidence": ["request_sent"]},
            ],
            "observed_websockets": [websocket_url],
            "dispatched_websockets": [websocket_url],
            "invalid": False,
            "truncated": False,
        }
    )

    assert decoded.request_evidence[(request["method"], request["url"])] == frozenset(
        {
            "request_dispatched",
            "response_absent",
            "response_success",
            "state_change_blocked",
        }
    )
    assert decoded.websocket_evidence[websocket_url] == frozenset(
        {"request_sent", "handshake_confirmed"}
    )
    assert decoded.invalid is False
    assert decoded.overflow is False


@pytest.mark.parametrize("variant", ["empty", "nonempty", "overflow"])
def test_outer_v1_to_v2_to_v2_migration_is_idempotent_without_false_cap(
    tmp_path: Any,
    variant: str,
) -> None:
    request_limit = orchestrator_module._MAX_CHECKPOINT_RUNTIME_REQUESTS
    if variant == "empty":
        requests: list[dict[str, str]] = []
        websockets: list[str] = []
    elif variant == "nonempty":
        requests = [{"method": "GET", "url": "https://example.com/api/legacy"}]
        websockets = ["wss://example.com/socket/legacy"]
    else:
        requests = [
            {"method": "GET", "url": f"https://example.com/api/{index:05d}"}
            for index in range(request_limit + 1)
        ]
        websockets = []
    legacy = {
        "version": 1,
        "state": "collected",
        "observed_requests": requests,
        "observed_websockets": websockets,
        "truncated": False,
    }

    first = Orchestrator(_resume_config(tmp_path, f"runtime-v1-first-{variant}"))
    first._restore_runtime_checkpoint_state({"runtime_observation": legacy})
    migrated = first._build_runtime_checkpoint_state()
    first_codes = {issue.code for issue in first._completeness_issues}

    assert migrated["version"] == orchestrator_module._RUNTIME_CHECKPOINT_VERSION
    assert migrated["state"] == "partial"
    assert migrated["invalid"] is True
    assert migrated["truncated"] is (variant == "overflow")
    assert "collector_telemetry_invalid" in first_codes
    assert ("headless_runtime_observation_limit" in first_codes) is (
        variant == "overflow"
    )
    if variant == "nonempty":
        assert migrated["request_evidence"] == [
            {
                "method": "GET",
                "url": "https://example.com/api/legacy",
                "evidence": ["response_unknown"],
            }
        ]
        assert migrated["websocket_evidence"] == [
            {
                "url": "wss://example.com/socket/legacy",
                "evidence": ["request_sent"],
            }
        ]

    second = Orchestrator(_resume_config(tmp_path, f"runtime-v1-second-{variant}"))
    second._restore_runtime_checkpoint_state({"runtime_observation": migrated})
    remigrated = second._build_runtime_checkpoint_state()
    second_codes = {issue.code for issue in second._completeness_issues}

    assert remigrated == migrated
    assert second_codes == first_codes


def test_oversized_unordered_runtime_checkpoint_input_is_rejected_deterministically(
    tmp_path: Any,
) -> None:
    orchestrator = Orchestrator(_resume_config(tmp_path, "runtime-unordered"))
    limit = orchestrator_module._MAX_CHECKPOINT_RUNTIME_REQUESTS
    raw = {
        ("GET", f"https://example.com/api/{index}")
        for index in range(limit + 1)
    }

    decoded = orchestrator._decode_runtime_checkpoint_payload(
        {
            "version": orchestrator_module._RUNTIME_CHECKPOINT_VERSION,
            "observed_requests": raw,
            "observed_websockets": frozenset(),
        }
    )

    assert decoded.observed_requests == set()
    assert decoded.observed_websockets == set()
    assert decoded.overflow is True


def test_runtime_checkpoint_decoder_contains_hostile_len_and_unicode_scalars(
    tmp_path: Any,
) -> None:
    class HostileLenList(list[Any]):
        def __len__(self) -> int:
            raise RuntimeError("hostile length")

    orchestrator = Orchestrator(_resume_config(tmp_path, "runtime-hostile-len"))
    decoded = orchestrator._decode_runtime_checkpoint_payload(
        {
            "version": orchestrator_module._RUNTIME_CHECKPOINT_VERSION,
            "observed_requests": HostileLenList(
                [
                    ("GET", "https://example.com/valid"),
                    ("GET", "https://example.com/bad-\ud800"),
                ]
            ),
            "observed_websockets": HostileLenList(
                ["wss://example.com/valid", "wss://example.com/bad-\udfff"]
            ),
        }
    )

    assert decoded.observed_requests == {("GET", "https://example.com/valid")}
    assert decoded.observed_websockets == {"wss://example.com/valid"}
    assert decoded.invalid is True


def test_runtime_retention_order_is_identical_across_producer_merge_and_resume(
    tmp_path: Any,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(headless_module, "PLAYWRIGHT_AVAILABLE", True)
    limit = orchestrator_module._MAX_CHECKPOINT_RUNTIME_REQUESTS
    base = [
        {"method": "GET", "url": f"https://example.com/a/{index:05d}"}
        for index in range(limit)
    ]
    apostrophe_candidate = {
        "method": "GET",
        "url": "https://example.com/z/apostrophe'candidate",
    }
    first = {
        "version": orchestrator_module._RUNTIME_CHECKPOINT_VERSION,
        "observed_requests": base,
        "observed_websockets": [],
    }
    second = {
        "version": orchestrator_module._RUNTIME_CHECKPOINT_VERSION,
        "observed_requests": [apostrophe_candidate, base[0]],
        "observed_websockets": [],
    }

    collector = HeadlessCollector(CrawlerConfig())
    collector.load_resume_state({"runtime_observation": first})
    collector._load_runtime_observation_payload(second)
    producer_payload = collector.export_resume_state()["runtime_observation"]

    orchestrator = Orchestrator(_resume_config(tmp_path, "runtime-total-order"))
    orchestrator._merge_runtime_checkpoint_evidence({"runtime_observation": first})
    orchestrator._merge_runtime_checkpoint_evidence({"runtime_observation": second})
    merged_payload = orchestrator._build_runtime_checkpoint_state()

    assert producer_payload["observed_requests"] == merged_payload["observed_requests"]
    assert apostrophe_candidate not in producer_payload["observed_requests"]
    assert len(producer_payload["observed_requests"]) == limit


class _EmptyPhaseCollector:
    def __init__(self, *_args: Any, **_kwargs: Any) -> None:
        self.retryable_failures: list[dict[str, Any]] = []
        self.terminal_failures: list[dict[str, Any]] = []
        self.cap_events: list[dict[str, Any]] = []

    async def __aenter__(self) -> _EmptyPhaseCollector:
        return self

    async def __aexit__(self, *_args: Any) -> None:
        return None

    async def collect(self, _url: str, _scope: ScopePolicy):
        if False:
            yield None


class _TwoResumeFrontierCollector(_EmptyPhaseCollector):
    def __init__(self, *_args: Any, **_kwargs: Any) -> None:
        super().__init__()
        self.cursor = 0
        self.on_page_complete: Any = None

    def load_resume_state(self, state: dict[str, Any]) -> None:
        raw_cursor = state.get("cursor", 0)
        self.cursor = int(raw_cursor) if isinstance(raw_cursor, int) else 0

    def export_resume_state(self) -> dict[str, Any]:
        return {"cursor": self.cursor, "pending": self.cursor < 3}

    async def collect(self, url: str, _scope: ScopePolicy):
        self.cursor += 1
        if self.cursor < 3:
            self.cap_events = [
                {
                    "code": "test_resumable_frontier",
                    "url": url,
                    "discovered": 3,
                    "retained": self.cursor,
                    "dropped": 3 - self.cursor,
                    "resumable": True,
                    "phase": "static",
                }
            ]
        if self.on_page_complete is not None:
            await self.on_page_complete(self.export_resume_state())
        if False:
            yield None


class _AbsoluteCapCollector(_TwoResumeFrontierCollector):
    async def collect(self, url: str, _scope: ScopePolicy):
        self.cursor = 1
        self.cap_events = [
            {
                "code": "test_absolute_cap",
                "url": url,
                "discovered": 2,
                "retained": 1,
                "dropped": 1,
                "resumable": False,
                "phase": "static",
            }
        ]
        if self.on_page_complete is not None:
            await self.on_page_complete(self.export_resume_state())
        if False:
            yield None


def _patch_frontier_collectors(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        orchestrator_module,
        "StaticCollector",
        _TwoResumeFrontierCollector,
    )
    monkeypatch.setattr(orchestrator_module, "ManifestCollector", _EmptyPhaseCollector)
    monkeypatch.setattr(
        orchestrator_module,
        "is_url_safe",
        lambda *_args, **_kwargs: (True, "OK"),
    )


@pytest.mark.asyncio
async def test_resumable_cap_keeps_frontier_and_advances_across_two_checkpoints(
    tmp_path: Any,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _patch_frontier_collectors(monkeypatch)
    seed = "https://example.com"
    job_id = "two-resume-frontier"

    def config_factory() -> Config:
        return Config(
            cache_dir=tmp_path,
            job_id=job_id,
            resume=True,
            crawler=CrawlerConfig(max_depth=0, use_headless=False, rate_limit=0),
        )

    first = Orchestrator(config_factory())
    await first._stage_crawl([seed])
    first_state = first._crawl_stage_state
    assert first_state["crawl_complete_seed_phases"][seed] == ["manifest"]
    assert first_state["crawl_seed_phase_states"][seed]["static"]["cursor"] == 1
    assert first_state["crawl_complete_seeds"] == []

    second = Orchestrator(config_factory())
    checkpoint = await second._load_checkpoint([seed])
    assert checkpoint is not None
    await second._stage_crawl(
        [seed],
        checkpoint.js_refs,
        set(checkpoint.stage_state.get("crawl_complete_seeds", [])),
        {
            url: set(phases)
            for url, phases in checkpoint.stage_state.get(
                "crawl_complete_seed_phases", {}
            ).items()
        },
        second._parse_crawl_phase_states(
            checkpoint.stage_state.get("crawl_seed_phase_states", {})
        ),
    )
    second_state = second._crawl_stage_state
    assert second_state["crawl_seed_phase_states"][seed]["static"]["cursor"] == 2
    assert second_state["crawl_complete_seeds"] == []

    third = Orchestrator(config_factory())
    checkpoint = await third._load_checkpoint([seed])
    assert checkpoint is not None
    await third._stage_crawl(
        [seed],
        checkpoint.js_refs,
        set(checkpoint.stage_state.get("crawl_complete_seeds", [])),
        {
            url: set(phases)
            for url, phases in checkpoint.stage_state.get(
                "crawl_complete_seed_phases", {}
            ).items()
        },
        third._parse_crawl_phase_states(
            checkpoint.stage_state.get("crawl_seed_phase_states", {})
        ),
    )
    assert third._crawl_stage_state["crawl_complete_seeds"] == [seed]
    assert "crawl_seed_phase_states" not in third._crawl_stage_state
    assert "" not in third._retry_barriers


@pytest.mark.asyncio
async def test_non_resumable_cap_does_not_create_an_infinite_resume_barrier(
    tmp_path: Any,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        orchestrator_module,
        "StaticCollector",
        _AbsoluteCapCollector,
    )
    monkeypatch.setattr(orchestrator_module, "ManifestCollector", _EmptyPhaseCollector)
    monkeypatch.setattr(
        orchestrator_module,
        "is_url_safe",
        lambda *_args, **_kwargs: (True, "OK"),
    )
    seed = "https://example.com"
    orchestrator = Orchestrator(
        Config(
            cache_dir=tmp_path,
            job_id="absolute-cap",
            crawler=CrawlerConfig(max_depth=0, use_headless=False, rate_limit=0),
        )
    )

    await orchestrator._stage_crawl([seed])

    assert orchestrator._crawl_stage_state["crawl_complete_seeds"] == [seed]
    assert "crawl_seed_phase_states" not in orchestrator._crawl_stage_state
    assert "" not in orchestrator._retry_barriers
    cap_code = Orchestrator._canonical_cap_code("test_absolute_cap")
    assert cap_code is not None
    issue = next(
        issue
        for issue in orchestrator._build_completeness().issues
        if issue.code == cap_code
    )
    assert issue.details["resumable_frontier"] is False


def test_identical_completeness_issues_aggregate_counts_and_safe_details(
    tmp_path: Any,
) -> None:
    orchestrator = Orchestrator(_resume_config(tmp_path, "issue-aggregation"))
    for status in (429, 503):
        orchestrator._add_completeness_issue(
            code="analysis_parse_result_missing",
            stage="analyze",
            message="An asset had no usable parse result for rule analysis",
            retryable=True,
            affected_count=1,
            details={
                "event_count": 1,
                "dropped": 1,
                "status_codes": [status],
                "timeout_seconds": 7,
            },
        )

    issue = orchestrator._build_completeness().issues[0]
    assert issue.affected_count == 2
    assert issue.details["event_count"] == 2
    assert issue.details["dropped"] == 2
    assert issue.details["status_codes"] == [429, 503]
    assert issue.details["timeout_seconds"] == 7


class _RouteElement:
    def __init__(self) -> None:
        self.click_count = 0

    async def click(self) -> None:
        self.click_count += 1


class _RoutePage:
    def __init__(self, links: list[str]) -> None:
        self.url = "https://example.com/app"
        self.links = links
        self.elements = {link: _RouteElement() for link in links}

    async def evaluate(self, _script: str) -> dict[str, Any]:
        return {"links": self.links, "discovered": len(self.links)}

    async def query_selector(self, selector: str) -> _RouteElement | None:
        for link, element in self.elements.items():
            if selector == f'a[href="{link}"]':
                return element
        return None

    async def wait_for_load_state(self, _state: str, timeout: int) -> None:
        del timeout

    async def goto(self, url: str, wait_until: str, timeout: int) -> None:
        del url, wait_until, timeout


def _playwright_page(fake: _RoutePage) -> Page:
    page = MagicMock(spec=Page)
    page.url = fake.url
    page.evaluate = AsyncMock(side_effect=fake.evaluate)
    page.query_selector = AsyncMock(side_effect=fake.query_selector)
    page.wait_for_load_state = AsyncMock(side_effect=fake.wait_for_load_state)
    page.goto = AsyncMock(side_effect=fake.goto)
    typed_page: Page = page
    return typed_page


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("route_count", "expected_cap"),
    [(1, False), (2, False), (3, True)],
)
async def test_headless_route_budget_n_minus_one_n_n_plus_one(
    monkeypatch: pytest.MonkeyPatch,
    route_count: int,
    expected_cap: bool,
) -> None:
    monkeypatch.setattr(headless_module, "PLAYWRIGHT_AVAILABLE", True)

    async def no_sleep(_seconds: float) -> None:
        return None

    monkeypatch.setattr(headless_module.asyncio, "sleep", no_sleep)
    links = [f"/route-{index}" for index in range(route_count)]
    page = _RoutePage(links)
    collector = HeadlessCollector(
        CrawlerConfig(max_route_exploration=2, interactive_clicking=False)
    )

    await collector._explore_routes_impl(
        _playwright_page(page),
        page.url,
        _scope(),
    )

    state = collector.export_resume_state()
    assert state["route_explored_count"] == min(route_count, 2)
    assert sum(element.click_count for element in page.elements.values()) == min(
        route_count, 2
    )
    cap_events = [
        event
        for event in collector.cap_events
        if event["code"] == "headless_route_exploration_limit"
    ]
    assert bool(cap_events) is expected_cap
    if expected_cap:
        assert cap_events[0]["retained"] == 2
        assert cap_events[0]["dropped"] == 1


@pytest.mark.asyncio
async def test_headless_route_budget_is_cumulative_across_two_resumes(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(headless_module, "PLAYWRIGHT_AVAILABLE", True)

    async def no_sleep(_seconds: float) -> None:
        return None

    monkeypatch.setattr(headless_module.asyncio, "sleep", no_sleep)
    links = ["/one", "/two", "/three"]
    state: dict[str, Any] | None = None
    click_counts: list[int] = []

    for _attempt in range(3):
        collector = HeadlessCollector(
            CrawlerConfig(max_route_exploration=2, interactive_clicking=False)
        )
        if state is not None:
            collector.load_resume_state(state)
        page = _RoutePage(links)
        await collector._explore_routes_impl(
            _playwright_page(page),
            page.url,
            _scope(),
        )
        click_counts.append(
            sum(element.click_count for element in page.elements.values())
        )
        state = collector.export_resume_state()
        assert state["route_explored_count"] == 2
        assert state["next_route_index"] == 2

    assert click_counts == [2, 0, 0]


class _RuntimeSemanticHeadlessCollector(_EmptyPhaseCollector):
    def __init__(self, *_args: Any, **_kwargs: Any) -> None:
        super().__init__()
        self.observed_requests = {("GET", "https://example.com/api/live")}
        self.runtime_request_evidence = {
            ("GET", "https://example.com/api/live"): frozenset(
                {"request_dispatched", "response_success"}
            ),
            ("POST", "https://example.com/api/admin"): frozenset(
                {"request_dispatched", "state_change_blocked"}
            ),
        }
        self.dispatched_requests = {
            ("GET", "https://example.com/api/live"),
            ("POST", "https://example.com/api/admin"),
        }
        self.observed_websockets: set[str] = set()
        self.dispatched_websockets: set[str] = set()
        self.attempted_state_changes = [
            {
                "method": "POST",
                "url": "https://example.com/api/admin",
                "resource_type": "xhr",
                "allowed": False,
            }
        ]
        self.state_change_attempt_count = 1
        self.state_change_attempts_dropped = 0
        self.blocked_state_change_count = 1


@pytest.mark.asyncio
async def test_known_unobserved_action_suppresses_only_its_own_dormancy_candidate(
    tmp_path: Any,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(orchestrator_module, "StaticCollector", _EmptyPhaseCollector)
    monkeypatch.setattr(orchestrator_module, "ManifestCollector", _EmptyPhaseCollector)
    monkeypatch.setattr(
        orchestrator_module,
        "HeadlessCollector",
        _RuntimeSemanticHeadlessCollector,
    )
    monkeypatch.setattr(
        orchestrator_module,
        "is_url_safe",
        lambda *_args, **_kwargs: (True, "OK"),
    )
    orchestrator = Orchestrator(_resume_config(tmp_path, "runtime-phase-semantics"))
    orchestrator._seed_urls = ["https://example.com"]

    await orchestrator._crawl_url("https://example.com")

    assert orchestrator._runtime_observation_state == "collected"
    hidden = _endpoint("/api/admin")
    hidden.metadata["method"] = "POST"
    unrelated = _endpoint("/api/unrelated")
    unrelated.metadata["method"] = "POST"
    await orchestrator._stage_correlate([_endpoint("/api/live"), hidden, unrelated])
    assert "dormant_endpoint" not in hidden.tags
    assert "dormant_endpoint" in unrelated.tags
    checkpoint = orchestrator._build_runtime_checkpoint_state()
    assert checkpoint["blocked_state_change_count"] == 1
    assert checkpoint["dispatched_requests"]


@pytest.mark.asyncio
async def test_policy_blocked_request_suppresses_only_its_own_dormancy_candidate(
    tmp_path: Any,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class PolicyBlockedHeadlessCollector(_EmptyPhaseCollector):
        def __init__(self, *_args: Any, **_kwargs: Any) -> None:
            super().__init__()
            identity = ("GET", "https://example.com/api/policy")
            self.observed_requests: set[tuple[str, str]] = set()
            self.runtime_request_evidence = {
                identity: frozenset({"request_blocked"})
            }
            self.dispatched_requests: set[tuple[str, str]] = set()
            self.observed_websockets: set[str] = set()
            self.dispatched_websockets: set[str] = set()
            self.state_change_attempt_count = 0
            self.state_change_attempts_dropped = 0
            self.blocked_state_change_count = 0

    monkeypatch.setattr(orchestrator_module, "StaticCollector", _EmptyPhaseCollector)
    monkeypatch.setattr(orchestrator_module, "ManifestCollector", _EmptyPhaseCollector)
    monkeypatch.setattr(
        orchestrator_module,
        "HeadlessCollector",
        PolicyBlockedHeadlessCollector,
    )
    monkeypatch.setattr(
        orchestrator_module,
        "is_url_safe",
        lambda *_args, **_kwargs: (True, "OK"),
    )
    orchestrator = Orchestrator(_resume_config(tmp_path, "runtime-policy-blocked"))
    orchestrator._seed_urls = ["https://example.com"]

    await orchestrator._crawl_url("https://example.com")

    assert orchestrator._runtime_observation_state == "collected"
    blocked = _endpoint("/api/policy")
    unrelated = _endpoint("/api/unrelated")
    await orchestrator._stage_correlate([blocked, unrelated])
    assert "dormant_endpoint" not in blocked.tags
    assert blocked.metadata["runtime_observation_inconclusive"] is True
    assert "dormant_endpoint" in unrelated.tags


class _DirectProgressCrashCollector(_EmptyPhaseCollector):
    def __init__(self, *_args: Any, **_kwargs: Any) -> None:
        super().__init__()
        self.on_progress: Any = None
        self.observed_requests = {("GET", "https://example.com/api/progress")}
        self.runtime_request_evidence = {
            ("GET", "https://example.com/api/progress"): frozenset(
                {"request_dispatched", "response_success"}
            )
        }
        self.dispatched_requests = set(self.observed_requests)
        self.observed_websockets: set[str] = set()
        self.dispatched_websockets: set[str] = set()
        self.attempted_state_changes: list[dict[str, Any]] = []
        self.state_change_attempt_count = 0
        self.state_change_attempts_dropped = 0
        self.blocked_state_change_count = 0

    def export_resume_state(self) -> dict[str, Any]:
        return {
            "cursor": 7,
            "runtime_observation": {
                "version": orchestrator_module._RUNTIME_CHECKPOINT_VERSION,
                "observed_requests": [
                    {
                        "method": "GET",
                        "url": "https://example.com/api/progress",
                        "evidence": ["response_success"],
                    }
                ],
                "dispatched_requests": [
                    {"method": "GET", "url": "https://example.com/api/progress"}
                ],
                "observed_websockets": [],
                "dispatched_websockets": [],
                "blocked_state_change_count": 0,
                "truncated": False,
            },
        }

    async def collect(self, _url: str, _scope: ScopePolicy):
        assert self.on_progress is not None
        await self.on_progress(self.export_resume_state())
        raise RuntimeError("browser crashed after progress")
        yield


class _DirectUnpublishedProgressCrashCollector(_DirectProgressCrashCollector):
    async def collect(self, _url: str, _scope: ScopePolicy):
        assert self.on_progress is not None
        for cursor in (7, 8):
            state = self.export_resume_state()
            state["cursor"] = cursor
            await self.on_progress(state)
        raise RuntimeError("browser crashed with unpublished progress")
        yield


@pytest.mark.asyncio
async def test_direct_headless_progress_callback_persists_frontier_before_crash(
    tmp_path: Any,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(orchestrator_module, "StaticCollector", _EmptyPhaseCollector)
    monkeypatch.setattr(orchestrator_module, "ManifestCollector", _EmptyPhaseCollector)
    monkeypatch.setattr(
        orchestrator_module,
        "HeadlessCollector",
        _DirectProgressCrashCollector,
    )
    monkeypatch.setattr(
        orchestrator_module,
        "is_url_safe",
        lambda *_args, **_kwargs: (True, "OK"),
    )
    callbacks: list[dict[str, Any]] = []

    async def checkpoint_callback(
        phase: str,
        _refs: list[Any],
        _completed: set[str],
        state: dict[str, Any],
    ) -> None:
        assert phase == "headless"
        callbacks.append(state)

    orchestrator = Orchestrator(_resume_config(tmp_path, "direct-progress-crash"))
    await orchestrator._crawl_url(
        "https://example.com",
        on_page_complete=checkpoint_callback,
    )

    assert [state["cursor"] for state in callbacks] == [7]
    assert orchestrator._observed_requests == {
        ("GET", "https://example.com/api/progress")
    }
    assert orchestrator._runtime_observation_state == "partial"


@pytest.mark.asyncio
async def test_direct_headless_crash_forces_only_unpublished_progress(
    tmp_path: Any,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(orchestrator_module, "StaticCollector", _EmptyPhaseCollector)
    monkeypatch.setattr(orchestrator_module, "ManifestCollector", _EmptyPhaseCollector)
    monkeypatch.setattr(
        orchestrator_module,
        "HeadlessCollector",
        _DirectUnpublishedProgressCrashCollector,
    )
    monkeypatch.setattr(
        orchestrator_module,
        "is_url_safe",
        lambda *_args, **_kwargs: (True, "OK"),
    )
    callbacks: list[dict[str, Any]] = []

    async def checkpoint_callback(
        phase: str,
        _refs: list[Any],
        _completed: set[str],
        state: dict[str, Any],
    ) -> None:
        assert phase == "headless"
        callbacks.append(state)

    orchestrator = Orchestrator(_resume_config(tmp_path, "unpublished-progress-crash"))
    await orchestrator._crawl_url(
        "https://example.com",
        on_page_complete=checkpoint_callback,
    )

    assert [state["cursor"] for state in callbacks] == [7, 8]
    assert orchestrator._runtime_observation_state == "partial"


@pytest.mark.asyncio
@pytest.mark.parametrize("blocked_first", [False, True])
async def test_blocked_seed_makes_runtime_state_partial_independent_of_seed_order(
    tmp_path: Any,
    monkeypatch: pytest.MonkeyPatch,
    blocked_first: bool,
) -> None:
    class SuccessfulHeadless(_RuntimeSemanticHeadlessCollector):
        def __init__(self, *_args: Any, **_kwargs: Any) -> None:
            super().__init__()
            self.dispatched_requests = set(self.observed_requests)
            self.attempted_state_changes = []
            self.state_change_attempt_count = 0

    monkeypatch.setattr(orchestrator_module, "StaticCollector", _EmptyPhaseCollector)
    monkeypatch.setattr(orchestrator_module, "ManifestCollector", _EmptyPhaseCollector)
    monkeypatch.setattr(orchestrator_module, "HeadlessCollector", SuccessfulHeadless)
    monkeypatch.setattr(
        orchestrator_module,
        "is_url_safe",
        lambda url, *_args, **_kwargs: ("blocked" not in url, "policy blocked"),
    )
    order_label = "blocked-first" if blocked_first else "blocked-last"
    orchestrator = Orchestrator(_resume_config(tmp_path, f"seed-order-{order_label}"))
    seeds = ["https://blocked.example", "https://example.com"]
    if not blocked_first:
        seeds.reverse()

    for seed in seeds:
        await orchestrator._crawl_url(seed)

    assert orchestrator._runtime_observation_state == "partial"
