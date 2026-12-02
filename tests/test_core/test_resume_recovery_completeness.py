from __future__ import annotations

import ast
from collections.abc import AsyncIterator
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import httpx
import pytest

import bundleInspector.core.orchestrator as orchestrator_module
from bundleInspector.collector.base import BaseCollector
from bundleInspector.config import Config, CrawlerConfig, ParserConfig
from bundleInspector.core.orchestrator import Orchestrator
from bundleInspector.core.report_finalizer import finalize_report
from bundleInspector.core.resume_policy import (
    build_remote_resume_signature,
    build_stage_state_with_resume_signature,
)
from bundleInspector.mcp_server.privileged import PrivilegedAnalysisProjector
from bundleInspector.reporter.dashboard_reporter import DashboardReporter
from bundleInspector.reporter.json_reporter import JSONReporter
from bundleInspector.reporter.public_view import PublicReportProjector
from bundleInspector.reporter.sarif_reporter import SARIFReporter
from bundleInspector.storage.artifact_store import ArtifactStore
from bundleInspector.storage.finding_store import FindingStore
from bundleInspector.storage.job_repository import JobRepository
from bundleInspector.storage.models import (
    AnalysisCompleteness,
    Category,
    CompletenessIssue,
    CompletenessStatus,
    Confidence,
    Evidence,
    Finding,
    JSAsset,
    JSReference,
    PipelineCheckpoint,
    Report,
    Severity,
)


def _config(tmp_path: Path, job_id: str, *, sourcemaps: bool = False) -> Config:
    return Config(
        cache_dir=tmp_path,
        job_id=job_id,
        resume=True,
        crawler=CrawlerConfig(
            max_depth=0,
            use_headless=False,
            max_retries=0,
            rate_limit=0,
        ),
        parser=ParserConfig(
            beautify=False,
            resolve_sourcemaps=sourcemaps,
        ),
    )


def _cap_code(raw_code: str) -> str:
    code = Orchestrator._canonical_cap_code(raw_code)
    assert code is not None
    return code


_EXTERNAL_CAP_REPORT_CODE = "external_collector_cap"


def test_builtin_terminal_code_allowlist_matches_every_collector_literal() -> None:
    collector_dir = Path(orchestrator_module.__file__).parents[1] / "collector"
    literal_codes: set[str] = set()
    nonliteral_calls: list[tuple[str, int]] = []
    for name in ("static.py", "manifest.py", "headless.py"):
        path = collector_dir / name
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if (
                not isinstance(node, ast.Call)
                or not isinstance(node.func, ast.Attribute)
                or node.func.attr != "_record_terminal_failure"
            ):
                continue
            code_arg = node.args[2] if len(node.args) >= 3 else None
            if (
                isinstance(code_arg, ast.Constant)
                and isinstance(code_arg.value, str)
            ):
                literal_codes.add(code_arg.value)
            else:
                nonliteral_calls.append((name, node.lineno))

    assert nonliteral_calls == []
    assert literal_codes | {"crawl_terminal_failure"} == (
        orchestrator_module._BUILTIN_COLLECTOR_TERMINAL_CODES
    )


@pytest.mark.parametrize(
    ("telemetry_name", "base_record", "fallback_code"),
    [
        (
            "terminal_failures",
            {
                "phase": "static",
                "url": "https://example.com/app.js",
                "reason": "HTTP terminal",
                "status": 403,
            },
            "crawl_terminal_failure",
        ),
        (
            "cap_events",
            {
                "phase": "static",
                "url": "https://example.com/app.js",
                "unit": "page",
                "discovered": 1,
                "retained": 0,
                "dropped": 1,
                "resumable": False,
            },
            "crawl_cap_reached",
        ),
    ],
)
def test_missing_collector_code_uses_fallback_but_present_falsey_codes_are_invalid(
    tmp_path: Path,
    telemetry_name: str,
    base_record: dict[str, Any],
    fallback_code: str,
) -> None:
    raw_records = [dict(base_record)]
    for falsey_code in ("", None, 0, False, [], {}):
        raw_records.append({**base_record, "code": falsey_code})
    collector = SimpleNamespace(**{telemetry_name: raw_records})

    normalized, unknown = Orchestrator(
        _config(tmp_path, f"falsey-{telemetry_name}")
    )._bounded_collector_records(
        telemetry_name,
        collector=collector,
        nested=None,
        phase_name="static",
    )

    assert len(normalized) == 1
    assert normalized[0]["code"] == fallback_code
    assert unknown == 6


def test_terminal_status_accepts_only_absent_or_none_no_status_values(
    tmp_path: Path,
) -> None:
    invalid_statuses: tuple[Any, ...] = (
        False,
        True,
        -1,
        1 << 63,
        "403",
        403.0,
        [],
        {},
    )
    records = [
        {
            "code": "static_http_terminal",
            "phase": "static",
            "url": "https://example.com/missing-status.js",
            "reason": "missing status is compatible",
        },
        {
            "code": "static_http_terminal",
            "phase": "static",
            "url": "https://example.com/none-status.js",
            "reason": "explicit none is compatible",
            "status": None,
        },
        *[
            {
                "code": "static_http_terminal",
                "phase": "static",
                "url": f"https://example.com/invalid-status-{index}.js",
                "reason": f"invalid status {index}",
                "status": status,
            }
            for index, status in enumerate(invalid_statuses)
        ],
    ]

    normalized, unknown = Orchestrator(
        _config(tmp_path, "typed-terminal-status")
    )._bounded_collector_records(
        "terminal_failures",
        collector=SimpleNamespace(terminal_failures=records),
        nested=None,
        phase_name="static",
    )

    assert len(normalized) == 2
    assert [record["status"] for record in normalized] == [None, None]
    assert unknown == len(invalid_statuses)


def test_cap_resumable_requires_an_explicit_boolean(tmp_path: Path) -> None:
    invalid_resumable: tuple[Any, ...] = (
        None,
        0,
        1,
        "false",
        "",
        [],
        {},
    )

    def event(index: int, resumable: Any = ...) -> dict[str, Any]:
        record: dict[str, Any] = {
            "code": "static_max_pages_reached",
            "phase": "static",
            "url": f"https://example.com/cap-{index}",
            "unit": f"page-{index}",
            "discovered": 2,
            "retained": 1,
            "dropped": 1,
        }
        if resumable is not ...:
            record["resumable"] = resumable
        return record

    records = [
        event(0, False),
        event(1, True),
        event(2),
        *[
            event(index + 3, resumable)
            for index, resumable in enumerate(invalid_resumable)
        ],
    ]
    normalized, unknown = Orchestrator(
        _config(tmp_path, "typed-cap-resumable")
    )._bounded_collector_records(
        "cap_events",
        collector=SimpleNamespace(cap_events=records),
        nested=None,
        phase_name="static",
    )

    assert len(normalized) == 2
    assert [record["resumable"] for record in normalized] == [False, True]
    assert unknown == len(invalid_resumable) + 1


def test_terminal_status_fan_in_is_bounded_in_checkpoint_and_final_report(
    tmp_path: Path,
) -> None:
    status_limit = 4096
    failure_count = status_limit * 2
    orchestrator = Orchestrator(_config(tmp_path, "status-fan-in-boundary"))
    message = (
        "Crawl phase 'static' lost coverage because one or more requests "
        "were terminally rejected"
    )
    for batch in range(2):
        orchestrator._merge_collector_issue(
            code="collector_telemetry",
            message=message,
            affected_count=status_limit,
            details={
                "phase": "static",
                "failure_count": status_limit,
                "status_codes": list(
                    range(batch * status_limit, (batch + 1) * status_limit)
                ),
            },
        )

    checkpoint = PipelineCheckpoint(
        job_id="status-fan-in-boundary",
        completeness=orchestrator._build_completeness(),
    )
    report = Report(completeness=checkpoint.completeness.model_copy(deep=True))
    finalize_report(report)
    first_dump = report.model_dump(mode="json")

    for issue in (
        checkpoint.completeness.issues[0],
        report.completeness.issues[0],
    ):
        assert issue.code == "collector_telemetry"
        assert issue.affected_count == failure_count
        assert issue.details["failure_count"] == failure_count
        assert len(issue.details["status_codes"]) <= status_limit
        assert issue.details["status_codes"] == sorted(
            set(issue.details["status_codes"])
        )

    finalize_report(report)
    assert report.model_dump(mode="json") == first_dump


def test_retryable_cap_fan_in_is_bounded_in_checkpoint_and_final_report(
    tmp_path: Path,
) -> None:
    maximum = (1 << 63) - 1
    telemetry_limit = 4096
    per_seed = (maximum // telemetry_limit) * telemetry_limit
    private_code = f"collector_cap_external_{'c' * 64}"
    orchestrator = Orchestrator(_config(tmp_path, "cap-fan-in-boundary"))
    message = "Crawl phase 'static' reached a deterministic collection cap"
    for _ in range(2):
        orchestrator._merge_collector_issue(
            code=private_code,
            message=message,
            retryable=True,
            affected_count=per_seed,
            details={
                "phase": "static",
                "event_count": telemetry_limit,
                "discovered": per_seed,
                "retained": 0,
                "dropped": per_seed,
                "resumable_frontier": True,
                "recovery_class": "retryable_frontier",
                "_collector_cap_code_version": 1,
            },
        )

    checkpoint = PipelineCheckpoint(
        job_id="cap-fan-in-boundary",
        completeness=orchestrator._build_completeness(),
    )
    report = Report(completeness=checkpoint.completeness.model_copy(deep=True))
    finalize_report(report)
    first_dump = report.model_dump(mode="json")

    checkpoint_issue = checkpoint.completeness.issues[0]
    report_issue = report.completeness.issues[0]
    assert checkpoint_issue.code == private_code
    assert report_issue.code == _EXTERNAL_CAP_REPORT_CODE
    for issue in (checkpoint_issue, report_issue):
        details = issue.details
        assert 0 <= issue.affected_count <= maximum
        assert issue.affected_count == details["dropped"]
        assert details["retained"] + details["dropped"] <= details["discovered"]
        assert all(
            0 <= details[name] <= maximum
            for name in ("event_count", "discovered", "retained", "dropped")
        )

    finalize_report(report)
    assert report.model_dump(mode="json") == first_dump


def test_non_cap_numeric_issue_merge_remains_additive() -> None:
    existing = CompletenessIssue(
        code="custom_analysis_contract",
        stage="analyze",
        message="Custom analysis loss",
        affected_count=2,
        details={"event_count": 3, "dropped": 2},
    )
    candidate = CompletenessIssue(
        code="custom_analysis_contract",
        stage="analyze",
        message="Custom analysis loss",
        affected_count=5,
        details={"event_count": 7, "dropped": 5},
    )

    Orchestrator._merge_completeness_issue_values(
        existing,
        candidate,
        accumulate=True,
    )

    assert existing.affected_count == 7
    assert existing.details == {"event_count": 10, "dropped": 7}


class _EmptyCollector:
    def __init__(self, *_args: Any, **_kwargs: Any) -> None:
        self.retryable_failures: list[dict[str, Any]] = []
        self.terminal_failures: list[dict[str, Any]] = []
        self.cap_events: list[dict[str, Any]] = []

    async def __aenter__(self) -> _EmptyCollector:
        return self

    async def __aexit__(self, *_args: Any) -> None:
        return None

    async def collect(self, _url: str, _scope: Any) -> AsyncIterator[Any]:
        if False:
            yield None


class _RecoveringCrawlCollector(_EmptyCollector):
    calls = 0

    async def collect(self, url: str, _scope: Any) -> AsyncIterator[Any]:
        type(self).calls += 1
        if self.calls == 1:
            self.retryable_failures = [
                {
                    "url": url,
                    "reason": "HTTP 503",
                    "status": 503,
                    "phase": "static",
                }
            ]
        if False:
            yield None


class _RecoveringCrawlWithTerminalCollector(_RecoveringCrawlCollector):
    async def collect(self, url: str, _scope: Any) -> AsyncIterator[Any]:
        async for ref in super().collect(url, _scope):
            yield ref
        if self.calls == 1:
            self.terminal_failures = [
                {
                    "code": "PRIVATE_TERMINAL_TOKEN_CANARY_93AF",
                    "url": f"{url}/forbidden",
                    "reason": "HTTP 403",
                    "status": 403,
                    "phase": "static",
                }
            ]


class _RefailingCrawlCollector(_EmptyCollector):
    calls = 0

    async def collect(self, url: str, _scope: Any) -> AsyncIterator[Any]:
        type(self).calls += 1
        failure_count = 2 if self.calls == 1 else 1
        self.retryable_failures = [
            {
                "url": f"{url}/page-{index}",
                "reason": "HTTP 503",
                "status": 503,
                "phase": "static",
            }
            for index in range(failure_count)
        ]
        if False:
            yield None


class _ScriptCollector(_EmptyCollector):
    source = 'fetch("/api/recovered");'

    async def collect(self, url: str, _scope: Any) -> AsyncIterator[JSReference]:
        yield JSReference(url=f"{url}/app.js", inline_content=self.source)


class _NetworkScriptCollector(_EmptyCollector):
    async def collect(self, url: str, _scope: Any) -> AsyncIterator[JSReference]:
        yield JSReference(url=f"{url}/app.js")


class _ThreeRunFrontierCollector(_EmptyCollector):
    def __init__(self, *_args: Any, **_kwargs: Any) -> None:
        super().__init__()
        self.cursor = 0
        self.on_page_complete: Any = None

    def load_resume_state(self, state: dict[str, Any]) -> None:
        cursor = state.get("cursor", 0)
        self.cursor = cursor if isinstance(cursor, int) else 0

    def export_resume_state(self) -> dict[str, Any]:
        return {
            "cursor": self.cursor,
            "pending": self.cursor < 3,
        }

    async def collect(self, url: str, _scope: Any) -> AsyncIterator[Any]:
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


class _RetryableSnapshotCollector(_EmptyCollector):
    def __init__(self, *_args: Any, **_kwargs: Any) -> None:
        super().__init__()
        self.on_page_complete: Any = None

    def export_resume_state(self) -> dict[str, Any]:
        return {"cursor": 1, "pending": True}

    async def collect(self, url: str, _scope: Any) -> AsyncIterator[Any]:
        self.cap_events = [
            {
                "code": "retryable_snapshot_cap",
                "url": f"{url}/same-loss-unit",
                "unit": "same-loss-unit",
                "discovered": 10,
                "retained": 5,
                "dropped": 5,
                "resumable": True,
                "phase": "static",
            },
            {
                "code": "retryable_snapshot_cap",
                "url": f"{url}/same-loss-unit",
                "unit": "same-loss-unit",
                "discovered": 12,
                "retained": 6,
                "dropped": 6,
                "resumable": True,
                "phase": "static",
            },
            {
                "code": "retryable_snapshot_cap",
                "url": f"{url}/distinct-loss-unit",
                "unit": "distinct-loss-unit",
                "discovered": 4,
                "retained": 1,
                "dropped": 3,
                "resumable": True,
                "phase": "static",
            },
        ]
        if self.on_page_complete is not None:
            await self.on_page_complete(self.export_resume_state())
        if False:
            yield None


class _MixedFrontierCollector(_ThreeRunFrontierCollector):
    def export_resume_state(self) -> dict[str, Any]:
        return {
            "cursor": self.cursor,
            "pending": self.cursor < 2,
        }

    async def collect(self, url: str, _scope: Any) -> AsyncIterator[Any]:
        self.cursor += 1
        self.cap_events = [
            {
                "code": "mixed_cap",
                "url": f"{url}/permanent",
                "discovered": 6,
                "retained": 2,
                "dropped": 4,
                "resumable": False,
                "phase": "static",
            }
        ]
        if self.cursor < 2:
            self.cap_events.append(
                {
                    "code": "mixed_cap",
                    "url": f"{url}/recoverable",
                    "discovered": 2,
                    "retained": 1,
                    "dropped": 1,
                    "resumable": True,
                    "phase": "static",
                }
            )
        if self.on_page_complete is not None:
            await self.on_page_complete(self.export_resume_state())
        if False:
            yield None


class _MissingFrontierCollector(_EmptyCollector):
    async def collect(self, url: str, _scope: Any) -> AsyncIterator[Any]:
        self.cap_events = [
            {
                "code": "missing_frontier_cap",
                "url": url,
                "discovered": 3,
                "retained": 1,
                "dropped": 2,
                "resumable": True,
                "phase": "static",
            }
        ]
        if False:
            yield None


class _PermanentUnionCollector(_ThreeRunFrontierCollector):
    async def collect(self, url: str, _scope: Any) -> AsyncIterator[Any]:
        self.cursor += 1
        self.cap_events = [
            {
                "code": "permanent_union_cap",
                "url": f"{url}/PRIVATE_CAP_UNIT_A",
                "unit": "PRIVATE_UNIT_A",
                "discovered": 6,
                "retained": 2,
                "dropped": 4,
                "resumable": False,
                "phase": "static",
            }
        ]
        if self.cursor >= 2:
            self.cap_events.append(
                {
                    "code": "permanent_union_cap",
                    "url": f"{url}/PRIVATE_CAP_UNIT_B",
                    "unit": "PRIVATE_UNIT_B",
                    "discovered": 5,
                    "retained": 2,
                    "dropped": 3,
                    "resumable": False,
                    "phase": "static",
                }
            )
        if self.cursor < 3:
            self.cap_events.append(
                {
                    "code": "permanent_union_cap",
                    "url": f"{url}/recoverable",
                    "unit": "RECOVERABLE_UNIT",
                    "discovered": 3,
                    "retained": self.cursor,
                    "dropped": 3 - self.cursor,
                    "resumable": True,
                    "phase": "static",
                }
            )
        if self.on_page_complete is not None:
            await self.on_page_complete(self.export_resume_state())
        if False:
            yield None


class _OverflowCapCollector(_EmptyCollector):
    async def collect(self, url: str, _scope: Any) -> AsyncIterator[Any]:
        self.cap_events = [
            {
                "code": "overflow_cap",
                "url": f"{url}/PRIVATE_OVERFLOW_A",
                "unit": "PRIVATE_OVERFLOW_UNIT_A",
                "discovered": 4,
                "retained": 2,
                "dropped": 2,
                "resumable": False,
                "phase": "static",
            },
            {
                "code": "overflow_cap",
                "url": f"{url}/PRIVATE_OVERFLOW_B",
                "unit": "PRIVATE_OVERFLOW_UNIT_B",
                "discovered": 5,
                "retained": 2,
                "dropped": 3,
                "resumable": False,
                "phase": "static",
            },
        ]
        if False:
            yield None


class _GroupOverflowCapCollector(_EmptyCollector):
    async def collect(self, url: str, _scope: Any) -> AsyncIterator[Any]:
        self.cap_events = [
            {
                "code": f"group_overflow_cap_{index}",
                "url": f"{url}/PRIVATE_GROUP_OVERFLOW_{index}",
                "discovered": 2,
                "retained": 1,
                "dropped": 1,
                "resumable": False,
                "phase": "static",
            }
            for index in range(2)
        ]
        if False:
            yield None


def _hostile_cap_event(index: int) -> dict[str, Any]:
    return {
        "code": "hostile_stream_cap",
        "url": "https://example.com/private",
        "unit": f"private-unit-{index}",
        "discovered": 2,
        "retained": 1,
        "dropped": 1,
        "resumable": False,
        "phase": "static",
    }


class _CountingCapIterable:
    iterated = 0

    def __iter__(self):
        for index in range(50_000):
            type(self).iterated += 1
            yield _hostile_cap_event(index)


class _CountingCapList(list[dict[str, Any]]):
    iterated = 0

    def __iter__(self):
        for item in super().__iter__():
            type(self).iterated += 1
            yield item


class _HostileTelemetryCollector(_EmptyCollector):
    use_list = False

    def __init__(self, *_args: Any, **_kwargs: Any) -> None:
        self.retryable_failures: list[dict[str, Any]] = []
        self.terminal_failures: list[dict[str, Any]] = []
        self._events = (
            _CountingCapList(_hostile_cap_event(index) for index in range(50_000))
            if self.use_list
            else _CountingCapIterable()
        )

    @property
    def cap_events(self):
        return self._events


class _HugeCodeCollector(_EmptyCollector):
    async def collect(self, url: str, _scope: Any) -> AsyncIterator[Any]:
        self.cap_events = [
            {
                "code": "x" * 1_000_000,
                "url": url,
                "unit": "private-huge-code-unit",
                "discovered": 2,
                "retained": 1,
                "dropped": 1,
                "resumable": False,
                "phase": "static",
            }
        ]
        if False:
            yield None


class _PrivateTerminalCodesCollector(_EmptyCollector):
    async def collect(self, url: str, _scope: Any) -> AsyncIterator[Any]:
        self.terminal_failures = [
            {
                "code": "PRIVATE_TERMINAL_CODE_CANARY_A_31F8",
                "url": f"{url}/same",
                "reason": "HTTP 403",
                "status": 403,
                "phase": "static",
            },
            {
                "code": "PRIVATE_TERMINAL_CODE_CANARY_B_94C2",
                "url": f"{url}/same",
                "reason": "HTTP 403",
                "status": 403,
                "phase": "static",
            },
            {
                "code": "x" * 1_000_000,
                "url": f"{url}/huge",
                "reason": "malformed code",
                "status": 400,
                "phase": "static",
            },
        ]
        if False:
            yield None


class _HugeUnitCollector(_EmptyCollector):
    async def collect(self, url: str, _scope: Any) -> AsyncIterator[Any]:
        self.cap_events = [
            {
                "code": "HUGE_UNIT_CODE_CANARY",
                "url": url,
                "unit": "u" * 1_000_000,
                "discovered": 2,
                "retained": 1,
                "dropped": 1,
                "resumable": False,
                "phase": "static",
            }
        ]
        if False:
            yield None


class _FullUnitIdentityCollector(BaseCollector):
    name = "static"

    async def collect(
        self,
        _url: str,
        _scope: Any,
    ) -> AsyncIterator[JSReference]:
        if False:
            yield JSReference(url="")


def _patch_collectors(
    monkeypatch: pytest.MonkeyPatch,
    static_collector: type[_EmptyCollector],
) -> None:
    monkeypatch.setattr(orchestrator_module, "StaticCollector", static_collector)
    monkeypatch.setattr(orchestrator_module, "ManifestCollector", _EmptyCollector)
    monkeypatch.setattr(
        orchestrator_module,
        "is_url_safe",
        lambda *_args, **_kwargs: (True, "OK"),
    )


def _checkpoint_bytes(tmp_path: Path, job_id: str) -> bytes:
    return (tmp_path / job_id / "checkpoint.json").read_bytes()


def test_cap_loss_fingerprint_distinguishes_long_identity_suffixes() -> None:
    long_url_prefix = "https://example.com/" + ("x" * 9000)
    long_unit_prefix = "unit-" + ("y" * 160)
    url_a = Orchestrator._cap_loss_fingerprint(
        "long_identity_cap",
        "static",
        {"url": f"{long_url_prefix}A", "unit": "same"},
    )
    url_b = Orchestrator._cap_loss_fingerprint(
        "long_identity_cap",
        "static",
        {"url": f"{long_url_prefix}B", "unit": "same"},
    )
    unit_a = Orchestrator._cap_loss_fingerprint(
        "long_identity_cap",
        "static",
        {"url": "https://example.com/same", "unit": f"{long_unit_prefix}A"},
    )
    unit_b = Orchestrator._cap_loss_fingerprint(
        "long_identity_cap",
        "static",
        {"url": "https://example.com/same", "unit": f"{long_unit_prefix}B"},
    )
    assert url_a != url_b
    assert unit_a != unit_b


def test_base_cap_events_preserve_full_same_prefix_unit_identity_privately(
    tmp_path: Path,
) -> None:
    collector = _FullUnitIdentityCollector()
    raw_code = "EXTENSION_UNIT_CODE_CANARY"
    prefix = "PRIVATE_UNIT_CANARY_" + ("u" * 80)
    units = (f"{prefix}A", f"{prefix}B")
    for unit in units:
        collector._record_cap_event(
            code=raw_code,
            url="https://example.com/same",
            unit=unit,
            discovered=1,
            retained=0,
            dropped=1,
            resumable=False,
        )

    assert [event["unit"] for event in collector.cap_events] == list(units)

    orchestrator = Orchestrator(_config(tmp_path, "full-cap-unit"))
    records, unknown = orchestrator._bounded_collector_records(
        "cap_events",
        collector=collector,
        nested=None,
        phase_name="static",
    )
    assert unknown == 0
    assert len(records) == 2
    affected_count, details = orchestrator._record_permanent_cap_events(
        code=raw_code,
        phase="static",
        events=records,
    )
    orchestrator._replace_collector_issue(
        code=raw_code,
        message="Crawl phase 'static' reached a deterministic collection cap",
        affected_count=affected_count,
        details=details,
    )

    assert affected_count == 2
    assert details["event_count"] == 2
    checkpoint_state = str(orchestrator._build_cap_loss_ledger_checkpoint_state())
    report = Report(completeness=orchestrator._build_completeness())
    serialized = (
        checkpoint_state,
        report.model_dump_json(),
        SARIFReporter().generate(report),
        DashboardReporter().generate(report),
        PublicReportProjector(b"p" * 32).project(report).model_dump_json(),
        PrivilegedAnalysisProjector(b"k" * 32).completeness(
            report
        ).model_dump_json(),
    )
    for surface in serialized:
        assert raw_code not in surface
        assert all(unit not in surface for unit in units)


def test_cap_loss_groups_distinguish_long_codes_with_the_same_prefix(
    tmp_path: Path,
) -> None:
    orchestrator = Orchestrator(_config(tmp_path, "long-cap-codes"))
    prefix = "EXTENSION_LONG_CAP_CANARY_" + ("x" * 160)
    codes = (
        f"{prefix}A",
        f"{prefix}B",
        "EXTENSION_SHORT_CAP_CODE_CANARY",
    )
    losses = (1, 2, 3)

    for code, dropped in zip(codes, losses, strict=True):
        affected_count, details = orchestrator._record_permanent_cap_events(
            code=code,
            phase="static",
            events=[
                {
                    "url": "https://example.com/same",
                    "unit": "same",
                    "discovered": dropped,
                    "retained": 0,
                    "dropped": dropped,
                }
            ],
        )
        orchestrator._replace_collector_issue(
            code=code,
            message="Crawl phase 'static' reached a deterministic collection cap",
            affected_count=affected_count,
            details=details,
        )

    assert len(orchestrator._permanent_cap_loss_ledger) == 3
    issues = [
        issue
        for issue in orchestrator._completeness_issues
        if issue.details.get("recovery_class") == "permanent_loss"
    ]
    assert len(issues) == 3
    assert sum(issue.affected_count for issue in issues) == 6
    assert len({issue.code for issue in issues}) == 3
    assert all(len(issue.code) <= 160 for issue in issues)
    assert all(
        issue.code.startswith("collector_cap_external_")
        for issue in issues
    )
    assert _cap_code("static_page_link_limit") == "static_page_link_limit"

    repeated_count, repeated_details = orchestrator._record_permanent_cap_events(
        code=codes[0],
        phase="static",
        events=[
            {
                "url": "https://example.com/same",
                "unit": "same",
                "discovered": 1,
                "retained": 0,
                "dropped": 1,
            }
        ],
    )
    assert repeated_count == 1
    assert repeated_details["dropped"] == 1
    assert len(orchestrator._permanent_cap_loss_ledger) == 3

    report = Report(completeness=orchestrator._build_completeness())
    public = PublicReportProjector(b"p" * 32).project(report)
    assert {
        issue.code for issue in public.completeness.issues
    } == {"analysis_incomplete"}
    serialized = (
        report.model_dump_json(),
        SARIFReporter().generate(report),
        DashboardReporter().generate(report),
        PrivilegedAnalysisProjector(b"k" * 32).completeness(
            report
        ).model_dump_json(),
    )
    for surface in serialized:
        assert all(code not in surface for code in codes)
        assert "EXTENSION_LONG_CAP_CANARY" not in surface
        assert "EXTENSION_SHORT_CAP_CODE_CANARY" not in surface


def test_legacy_truncated_long_code_ledger_migrates_to_unknown_floor(
    tmp_path: Path,
) -> None:
    orchestrator = Orchestrator(_config(tmp_path, "legacy-long-cap-code"))
    raw_code = "extension_cap_" + ("x" * 200)
    legacy_group = (raw_code[:160], "static")
    orchestrator._permanent_cap_loss_ledger[legacy_group] = {
        "a" * 64: {
            "discovered": 6,
            "retained": 2,
            "dropped": 4,
        }
    }
    issue = CompletenessIssue(
        code=raw_code,
        stage="crawl",
        message="legacy long-code cap",
        retryable=False,
        affected_count=4,
        details={
            "phase": "static",
            "event_count": 1,
            "discovered": 6,
            "retained": 2,
            "dropped": 4,
            "resumable_frontier": False,
            "recovery_class": "permanent_loss",
        },
    )

    orchestrator._restore_legacy_cap_loss_floor(issue)

    canonical_group = (issue.code, "static")
    assert legacy_group not in orchestrator._permanent_cap_loss_ledger
    assert canonical_group in orchestrator._permanent_cap_loss_floor
    assert orchestrator._permanent_cap_loss_unknown[canonical_group] == 1
    assert len(issue.code) <= 160
    assert issue.affected_count == 4
    assert issue.details["truncated_candidates_lower_bound"] == 4
    assert issue.details["truncated_candidates_unknown"] == 1

    repeated_count, repeated_details = orchestrator._record_permanent_cap_events(
        code=raw_code,
        phase="static",
        events=[
            {
                "url": "https://example.com/same",
                "unit": "same",
                "discovered": 6,
                "retained": 2,
                "dropped": 4,
            }
        ],
    )
    assert repeated_count == 4
    assert repeated_details["truncated_candidates_lower_bound"] == 4
    assert repeated_details["truncated_candidates_unknown"] == 1


def test_cap_loss_counter_selection_is_atomic_coherent_and_order_invariant(
    tmp_path: Path,
) -> None:
    observations = [
        {
            "url": "https://example.com/same",
            "unit": "same",
            "discovered": 10,
            "retained": 6,
            "dropped": 4,
        },
        {
            "url": "https://example.com/same",
            "unit": "same",
            "discovered": 8,
            "retained": 2,
            "dropped": 6,
        },
    ]
    details_by_order = []
    for index, events in enumerate((observations, list(reversed(observations)))):
        orchestrator = Orchestrator(_config(tmp_path, f"atomic-cap-{index}"))
        affected_count, details = orchestrator._record_permanent_cap_events(
            code="atomic_tuple_cap",
            phase="static",
            events=events,
        )
        assert affected_count == 6
        assert details["retained"] + details["dropped"] <= details["discovered"]
        details_by_order.append(details)

    assert details_by_order[0] == details_by_order[1]
    assert {
        name: details_by_order[0][name]
        for name in ("discovered", "retained", "dropped")
    } == {"discovered": 8, "retained": 2, "dropped": 6}

    fingerprint = "a" * 64
    restored_details = []
    for index, events in enumerate(
        (
            [
                {"fingerprint": fingerprint, **observations[0]},
                {"fingerprint": fingerprint, **observations[1]},
            ],
            [
                {"fingerprint": fingerprint, **observations[1]},
                {"fingerprint": fingerprint, **observations[0]},
            ],
        )
    ):
        orchestrator = Orchestrator(_config(tmp_path, f"atomic-restore-{index}"))
        orchestrator._restore_cap_loss_ledger(
            {
                orchestrator_module._CAP_LOSS_LEDGER_CHECKPOINT_KEY: {
                    "version": orchestrator_module._CAP_LOSS_LEDGER_VERSION,
                    "groups": [
                        {
                            "code": "atomic_tuple_cap",
                            "phase": "static",
                            "events": [
                                {
                                    key: value
                                    for key, value in event.items()
                                    if key
                                    in {
                                        "fingerprint",
                                        "discovered",
                                        "retained",
                                        "dropped",
                                    }
                                }
                                for event in events
                            ],
                            "unknown": 0,
                        }
                    ],
                }
            }
        )
        _, details = orchestrator._cap_loss_issue_details(
            (_cap_code("atomic_tuple_cap"), "static")
        )
        restored_details.append(details)

    assert restored_details[0] == restored_details[1] == details_by_order[0]


@pytest.mark.asyncio
async def test_successful_crawl_resume_removes_only_historical_retryable_issue(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _RecoveringCrawlWithTerminalCollector.calls = 0
    _patch_collectors(monkeypatch, _RecoveringCrawlWithTerminalCollector)
    seed = "https://example.com"
    job_id = "crawl-recovery"

    first = await Orchestrator(_config(tmp_path, job_id)).run([seed])
    assert first.completeness.status == CompletenessStatus.PARTIAL
    assert {
        issue.code for issue in first.completeness.issues
    } == {"collector_telemetry", "crawl_transient_failure"}
    first_surfaces = (
        first.model_dump_json(),
        JSONReporter().generate(first),
        SARIFReporter().generate(first),
        DashboardReporter().generate(first),
        PublicReportProjector(b"p" * 32).project(first).model_dump_json(),
        PrivilegedAnalysisProjector(b"k" * 32).completeness(first).model_dump_json(),
    )
    assert all(
        "PRIVATE_TERMINAL_TOKEN_CANARY_93AF" not in surface
        for surface in first_surfaces
    )
    sealed = _checkpoint_bytes(tmp_path, job_id)
    assert sealed.startswith(b"BICP1")
    assert b"crawl_transient_failure" not in sealed

    second = await Orchestrator(_config(tmp_path, job_id)).run([seed])
    assert second.completeness.status == CompletenessStatus.PARTIAL
    assert [issue.code for issue in second.completeness.issues] == [
        "collector_telemetry"
    ]
    assert "PRIVATE_TERMINAL_TOKEN_CANARY_93AF" not in second.model_dump_json()
    assert _RecoveringCrawlWithTerminalCollector.calls == 2


@pytest.mark.asyncio
async def test_legacy_extension_terminal_code_is_normalized_without_reclassifying_others(
    tmp_path: Path,
) -> None:
    seed = "https://example.com"
    job_id = "legacy-terminal-code-privacy"
    config = _config(tmp_path, job_id)
    config.ensure_dirs()
    raw_code = "PRIVATE_LEGACY_TERMINAL_CODE_CANARY_4C1D"
    second_raw_code = "PRIVATE_LEGACY_TERMINAL_CODE_CANARY_B_7A92"
    await FindingStore(tmp_path / job_id).store_checkpoint(
        PipelineCheckpoint(
            job_id=job_id,
            seed_urls=[seed],
            stage="crawl",
            stage_state=build_stage_state_with_resume_signature(
                {},
                build_remote_resume_signature(config),
            ),
            completeness=AnalysisCompleteness(
                status=CompletenessStatus.PARTIAL,
                issues=[
                    CompletenessIssue(
                        code=raw_code,
                        stage="crawl",
                        message=(
                            "Crawl phase 'static' lost coverage because one or more requests "
                            "were terminally rejected"
                        ),
                        affected_count=1,
                        details={
                            "phase": "static",
                            "failure_count": 1,
                            "status_codes": [403],
                        },
                    ),
                    CompletenessIssue(
                        code=second_raw_code,
                        stage="crawl",
                        message=(
                            "Crawl phase 'static' lost coverage because one or more requests "
                            "were terminally rejected"
                        ),
                        affected_count=2,
                        details={
                            "phase": "static",
                            "failure_count": 2,
                            "status_codes": [404],
                        },
                    ),
                    CompletenessIssue(
                        code="static_http_terminal",
                        stage="crawl",
                        message=(
                            "Crawl phase 'static' lost coverage because one or more requests "
                            "were terminally rejected"
                        ),
                        affected_count=1,
                        details={
                            "phase": "static",
                            "failure_count": 1,
                            "status_codes": [404],
                        },
                    ),
                    CompletenessIssue(
                        code="custom_crawl_contract",
                        stage="crawl",
                        message="Unrelated crawl completeness contract",
                        affected_count=1,
                        details={"limit": 1},
                    ),
                    CompletenessIssue(
                        code="custom_analysis_contract",
                        stage="analyze",
                        message="Unrelated analysis completeness contract",
                        affected_count=1,
                        details={
                            "failure_count": 1,
                            "status_codes": [500],
                        },
                    ),
                    CompletenessIssue(
                        code="custom_terminal_shaped_contract",
                        stage="crawl",
                        message="Different crawl contract with terminal-shaped details",
                        affected_count=1,
                        details={
                            "phase": "static",
                            "failure_count": 1,
                            "status_codes": [401],
                        },
                    ),
                ],
            ),
        )
    )

    orchestrator = Orchestrator(config)
    assert await orchestrator._load_checkpoint([seed]) is not None
    report = Report(completeness=orchestrator._build_completeness())
    assert [issue.code for issue in report.completeness.issues] == [
        "collector_telemetry",
        "static_http_terminal",
        "custom_crawl_contract",
        "custom_analysis_contract",
        "custom_terminal_shaped_contract",
    ]
    generic = report.completeness.issues[0]
    assert generic.affected_count == 3
    assert generic.details == {
        "phase": "static",
        "failure_count": 3,
        "status_codes": [403, 404],
    }
    surfaces = (
        report.model_dump_json(),
        JSONReporter().generate(report),
        SARIFReporter().generate(report),
        DashboardReporter().generate(report),
        PublicReportProjector(b"p" * 32).project(report).model_dump_json(),
        PrivilegedAnalysisProjector(b"k" * 32).completeness(
            report
        ).model_dump_json(),
    )
    assert all(
        raw_code not in surface and second_raw_code not in surface
        for surface in surfaces
    )


@pytest.mark.asyncio
async def test_released_terminal_shape_drops_reason_and_merges_extension_codes(
    tmp_path: Path,
) -> None:
    seed = "https://example.com"
    job_id = "released-terminal-code-privacy"
    config = _config(tmp_path, job_id)
    config.ensure_dirs()
    private_codes = (
        "PRIVATE_RELEASED_TERMINAL_A_8C2E",
        "PRIVATE_RELEASED_TERMINAL_B_13F7",
    )
    private_reasons = (
        "PRIVATE_RELEASED_REASON_A_5A91",
        "PRIVATE_RELEASED_REASON_B_6D04",
    )
    released_message = (
        "Crawl phase 'static' lost coverage because a request was terminally rejected"
    )
    await FindingStore(tmp_path / job_id).store_checkpoint(
        PipelineCheckpoint(
            job_id=job_id,
            seed_urls=[seed],
            stage="crawl",
            stage_state=build_stage_state_with_resume_signature(
                {},
                build_remote_resume_signature(config),
            ),
            completeness=AnalysisCompleteness(
                status=CompletenessStatus.PARTIAL,
                issues=[
                    *[
                        CompletenessIssue(
                            code=code,
                            stage="crawl",
                            message=released_message,
                            affected_count=count,
                            details={"phase": "static", "reason": reason},
                        )
                        for code, reason, count in zip(
                            private_codes,
                            private_reasons,
                            (1, 1),
                            strict=True,
                        )
                    ],
                    CompletenessIssue(
                        code="static_http_terminal",
                        stage="crawl",
                        message=released_message,
                        affected_count=1,
                        details={"phase": "static", "reason": "HTTP 451"},
                    ),
                    CompletenessIssue(
                        code="CUSTOM_RELEASED_NEAR_MATCH",
                        stage="crawl",
                        message="Different terminal contract",
                        affected_count=1,
                        details={
                            "phase": "static",
                            "reason": "CUSTOM_REASON_CONTROL",
                        },
                    ),
                ],
            ),
        )
    )

    orchestrator = Orchestrator(config)
    assert await orchestrator._load_checkpoint([seed]) is not None
    assert await orchestrator._load_checkpoint([seed]) is not None
    report = Report(completeness=orchestrator._build_completeness())
    assert [issue.code for issue in report.completeness.issues] == [
        "collector_telemetry",
        "static_http_terminal",
        "CUSTOM_RELEASED_NEAR_MATCH",
    ]
    generic = report.completeness.issues[0]
    assert generic.affected_count == 2
    assert generic.details == {
        "phase": "static",
        "failure_count": 2,
        "status_codes": [],
    }
    builtin = report.completeness.issues[1]
    assert builtin.affected_count == 1
    assert builtin.details == {
        "phase": "static",
        "failure_count": 1,
        "status_codes": [],
    }
    assert report.completeness.issues[2].details["reason"] == "CUSTOM_REASON_CONTROL"
    surfaces = (
        report.model_dump_json(),
        JSONReporter().generate(report),
        SARIFReporter().generate(report),
        DashboardReporter().generate(report),
        PublicReportProjector(b"p" * 32).project(report).model_dump_json(),
        PrivilegedAnalysisProjector(b"k" * 32).completeness(
            report
        ).model_dump_json(),
    )
    for surface in surfaces:
        for value in (*private_codes, *private_reasons):
            assert value not in surface


@pytest.mark.asyncio
async def test_extension_terminal_codes_collapse_privately_and_malformed_code_is_counted(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _patch_collectors(monkeypatch, _PrivateTerminalCodesCollector)
    report = await Orchestrator(
        _config(tmp_path, "private-terminal-code-boundary")
    ).run(["https://example.com"])

    generic = next(
        issue
        for issue in report.completeness.issues
        if issue.code == "collector_telemetry"
    )
    assert generic.affected_count == 2
    assert generic.details["failure_count"] == 2
    assert generic.details["status_codes"] == [403]
    truncated = next(
        issue
        for issue in report.completeness.issues
        if issue.code == "collector_terminal_failures_truncated"
    )
    assert truncated.details["truncated"] is True
    assert truncated.details["truncated_candidates_unknown"] == 1

    public = PublicReportProjector(b"p" * 32).project(report)
    privileged = PrivilegedAnalysisProjector(b"k" * 32).completeness(report)
    assert {
        issue.code for issue in public.completeness.issues
    } == {"analysis_incomplete", "collector_terminal_failures_truncated"}
    assert {
        issue.code.value for issue in privileged.issues
    } == {"collector_telemetry", "collector_terminal_failures_truncated"}
    surfaces = (
        report.model_dump_json(),
        JSONReporter().generate(report),
        SARIFReporter().generate(report),
        DashboardReporter().generate(report),
        public.model_dump_json(),
        privileged.model_dump_json(),
    )
    for surface in surfaces:
        assert "PRIVATE_TERMINAL_CODE_CANARY_A_31F8" not in surface
        assert "PRIVATE_TERMINAL_CODE_CANARY_B_94C2" not in surface
        assert "x" * 1_000 not in surface


@pytest.mark.asyncio
async def test_clean_crawl_resume_becomes_complete(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _RecoveringCrawlCollector.calls = 0
    _patch_collectors(monkeypatch, _RecoveringCrawlCollector)
    seed = "https://example.com"
    job_id = "crawl-clean-recovery"

    first = await Orchestrator(_config(tmp_path, job_id)).run([seed])
    second = await Orchestrator(_config(tmp_path, job_id)).run([seed])

    assert first.completeness.status == CompletenessStatus.PARTIAL
    assert second.completeness.status == CompletenessStatus.COMPLETE
    assert second.completeness.issues == []


@pytest.mark.asyncio
async def test_refailed_crawl_replaces_historical_count_and_checkpoint_load_is_idempotent(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _RefailingCrawlCollector.calls = 0
    _patch_collectors(monkeypatch, _RefailingCrawlCollector)
    seed = "https://example.com"
    job_id = "crawl-refailure"

    first = await Orchestrator(_config(tmp_path, job_id)).run([seed])
    first_issue = next(
        issue
        for issue in first.completeness.issues
        if issue.code == "crawl_transient_failure"
    )
    assert first_issue.affected_count == 2

    second = await Orchestrator(_config(tmp_path, job_id)).run([seed])
    second_issue = next(
        issue
        for issue in second.completeness.issues
        if issue.code == "crawl_transient_failure"
    )
    assert second_issue.affected_count == 1

    verifier = Orchestrator(_config(tmp_path, job_id))
    assert await verifier._load_checkpoint([seed]) is not None
    assert await verifier._load_checkpoint([seed]) is not None
    restored = [
        issue
        for issue in verifier._completeness_issues
        if issue.code == "crawl_transient_failure"
    ]
    assert len(restored) == 1
    assert restored[0].affected_count == 1


@pytest.mark.asyncio
async def test_successful_download_resume_clears_historical_retryable_issue(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _patch_collectors(monkeypatch, _NetworkScriptCollector)
    seed = "https://example.com"
    job_id = "download-recovery"
    download_calls = 0

    async def flaky_download(
        _orchestrator: Orchestrator,
        ref: JSReference,
    ) -> JSAsset:
        nonlocal download_calls
        download_calls += 1
        if download_calls == 1:
            raise httpx.ConnectError("temporary network failure")
        asset = JSAsset(url=ref.url, content=b"const recovered = true;")
        asset.compute_hash()
        return asset

    monkeypatch.setattr(Orchestrator, "_download_js", flaky_download)

    first = await Orchestrator(_config(tmp_path, job_id)).run([seed])
    assert any(
        issue.code == "download_transient_failure"
        for issue in first.completeness.issues
    )

    second = await Orchestrator(_config(tmp_path, job_id)).run([seed])
    assert second.completeness.status == CompletenessStatus.COMPLETE
    assert second.completeness.issues == []
    assert download_calls == 2


class _RecoveringSourceMapResolver:
    calls = 0

    def __init__(self, *_args: Any, **_kwargs: Any) -> None:
        self.last_diagnostic = SimpleNamespace(
            status="not_found",
            reason=None,
            discovered=False,
            reference=None,
            http_status=None,
        )

    async def setup(self) -> None:
        return None

    async def teardown(self) -> None:
        return None

    async def resolve(self, _source: str, url: str) -> None:
        type(self).calls += 1
        if self.calls == 1:
            self.last_diagnostic = SimpleNamespace(
                status="failed",
                reason="fetch_error",
                discovered=True,
                reference=f"{url}.map",
                http_status=None,
            )
        else:
            self.last_diagnostic = SimpleNamespace(
                status="not_found",
                reason=None,
                discovered=False,
                reference=None,
                http_status=None,
            )
        return None


@pytest.mark.asyncio
async def test_retryable_sourcemap_failure_rewinds_normalize_and_analysis(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class SourceMapScriptCollector(_ScriptCollector):
        source = 'fetch("/api/base");\n//# sourceMappingURL=app.js.map'

    _RecoveringSourceMapResolver.calls = 0
    _patch_collectors(monkeypatch, SourceMapScriptCollector)
    monkeypatch.setattr(
        orchestrator_module,
        "SourceMapResolver",
        _RecoveringSourceMapResolver,
    )
    seed = "https://example.com"
    job_id = "sourcemap-recovery"

    first = await Orchestrator(
        _config(tmp_path, job_id, sourcemaps=True)
    ).run([seed])
    assert any(
        issue.code == "sourcemap_resolution_failed"
        and issue.retryable
        for issue in first.completeness.issues
    )
    first_checkpoint = await FindingStore(tmp_path / job_id).get_checkpoint()
    assert first_checkpoint is not None
    assert first_checkpoint.stage == "download"
    assert first_checkpoint.stage_state["normalize_complete_hashes"] == []

    second = await Orchestrator(
        _config(tmp_path, job_id, sourcemaps=True)
    ).run([seed])
    assert second.completeness.status == CompletenessStatus.COMPLETE
    assert second.completeness.issues == []
    assert [
        finding.extracted_value
        for finding in second.findings
        if finding.extracted_value == "/api/base"
    ] == ["/api/base"]
    assert _RecoveringSourceMapResolver.calls == 2


@pytest.mark.asyncio
async def test_missing_parse_artifacts_recover_when_encrypted_source_reappears(
    tmp_path: Path,
) -> None:
    seed = "https://example.com"
    job_id = "parse-source-recovery"
    config = _config(tmp_path, job_id)
    config.ensure_dirs()
    source = b'fetch("/api/recovered");'
    asset = JSAsset(
        url=f"{seed}/app.js",
        content=source,
        size=len(source),
        parse_success=True,
        ast_hash="0" * 16,
    )
    asset.compute_hash()
    JobRepository(tmp_path).register_owner(job_id, "local")
    artifact_store = ArtifactStore(tmp_path / job_id / "artifacts")
    await artifact_store.store_asset_meta(asset)
    finding_store = FindingStore(tmp_path / job_id)
    await finding_store.store_checkpoint(
        PipelineCheckpoint(
            job_id=job_id,
            seed_urls=[seed],
            stage="parse",
            asset_hashes=[asset.content_hash],
            stage_state=build_stage_state_with_resume_signature(
                {"analyze_complete_hashes": [asset.content_hash]},
                build_remote_resume_signature(config),
            ),
        )
    )

    first = await Orchestrator(config).run([seed])
    assert any(
        issue.code == "resume_parse_source_missing"
        and issue.retryable
        for issue in first.completeness.issues
    )

    stored_hash, _ = await artifact_store.store_js(source, asset.url)
    assert stored_hash == asset.content_hash
    second = await Orchestrator(_config(tmp_path, job_id)).run([seed])
    assert second.completeness.status == CompletenessStatus.COMPLETE
    assert second.completeness.issues == []
    assert any(
        finding.extracted_value == "/api/recovered"
        for finding in second.findings
    )


@pytest.mark.asyncio
async def test_isolated_analyze_recovers_missing_shared_parse_result_without_stale_partial(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _patch_collectors(monkeypatch, _ScriptCollector)
    seed = "https://example.com"
    job_id = "analyze-recovery"
    first_orchestrator = Orchestrator(_config(tmp_path, job_id))

    async def omit_parse_results(
        assets: list[JSAsset],
        _processed_hashes: set[str] | None = None,
    ) -> None:
        for asset in assets:
            asset.parse_success = True
        first_orchestrator._parse_stage_state = {
            "parse_complete_hashes": sorted(asset.content_hash for asset in assets),
        }

    monkeypatch.setattr(first_orchestrator, "_stage_parse", omit_parse_results)
    first = await first_orchestrator.run([seed])
    assert first.completeness.status == CompletenessStatus.COMPLETE
    assert first.completeness.issues == []
    assert any(
        finding.extracted_value == "/api/recovered"
        for finding in first.findings
    )

    second = await Orchestrator(_config(tmp_path, job_id)).run([seed])
    assert second.completeness.status == CompletenessStatus.COMPLETE
    assert second.completeness.issues == []
    assert any(
        finding.extracted_value == "/api/recovered"
        for finding in second.findings
    )


@pytest.mark.asyncio
async def test_recoverable_cap_counts_replace_across_three_encrypted_resumes(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _patch_collectors(monkeypatch, _ThreeRunFrontierCollector)
    seed = "https://example.com"
    job_id = "three-run-cap-recovery"
    cap_code = _cap_code("test_resumable_frontier")

    first = await Orchestrator(_config(tmp_path, job_id)).run([seed])
    first_issue = next(
        issue
        for issue in first.completeness.issues
        if issue.code == _EXTERNAL_CAP_REPORT_CODE
    )
    assert first_issue.retryable is True
    assert first_issue.affected_count == 2
    assert first_issue.details["dropped"] == 2
    assert first_issue.details["resumable_frontier"] is True
    assert _checkpoint_bytes(tmp_path, job_id).startswith(b"BICP1")

    second = await Orchestrator(_config(tmp_path, job_id)).run([seed])
    second_issue = next(
        issue
        for issue in second.completeness.issues
        if issue.code == _EXTERNAL_CAP_REPORT_CODE
    )
    assert second_issue.retryable is True
    assert second_issue.affected_count == 1
    assert second_issue.details["dropped"] == 1

    verifier = Orchestrator(_config(tmp_path, job_id))
    assert await verifier._load_checkpoint([seed]) is not None
    assert await verifier._load_checkpoint([seed]) is not None
    assert [
        issue.affected_count
        for issue in verifier._completeness_issues
        if issue.code == cap_code
    ] == [1]

    third = await Orchestrator(_config(tmp_path, job_id)).run([seed])
    assert third.completeness.status == CompletenessStatus.COMPLETE
    assert third.completeness.issues == []


@pytest.mark.parametrize("change", ["version", "count", "duplicate", "extra_field"])
async def test_terminal_cap_identity_requires_matching_public_totals(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, change: str,
) -> None:
    _patch_collectors(monkeypatch, _PermanentUnionCollector)
    seed = "https://example.com"
    config = _config(tmp_path, "terminal-cap-binding")
    first = await Orchestrator(config).run([seed])
    store = FindingStore(config.cache_dir / config.job_id)
    checkpoint = await store.get_checkpoint()
    assert checkpoint is not None and checkpoint.terminal_analysis_snapshot is not None
    payload = checkpoint.stage_state[orchestrator_module._CAP_ISSUES_CHECKPOINT_KEY]
    private_code = _cap_code("permanent_union_cap")
    assert payload["issues"][0]["code"] == private_code
    assert private_code not in first.model_dump_json()
    assert checkpoint.completeness.issues[0].code == _EXTERNAL_CAP_REPORT_CODE
    if change == "version":
        payload["version"] = 2
    elif change == "count":
        payload["issues"][0]["affected_count"] = 1
        payload["issues"][0]["details"]["dropped"] = 1
    elif change == "duplicate":
        payload["issues"].append(dict(payload["issues"][0]))
    else:
        payload["issues"][0]["extra"] = "untrusted"
    await store.store_checkpoint(checkpoint)
    restored_owner = Orchestrator(_config(tmp_path, "terminal-cap-binding"))
    assert await restored_owner._load_checkpoint([seed]) is not None
    assert all(issue.code != private_code for issue in restored_owner._completeness_issues)
    assert sorted(
        (issue.retryable, issue.affected_count)
        for issue in restored_owner._completeness_issues
    ) == [(False, 4), (True, 2)]


@pytest.mark.asyncio
async def test_retryable_cap_snapshots_deduplicate_same_loss_unit_before_fan_in(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _patch_collectors(monkeypatch, _RetryableSnapshotCollector)

    report = await Orchestrator(
        _config(tmp_path, "retryable-cap-snapshot-dedup")
    ).run(["https://example.com"])
    issue = next(
        item
        for item in report.completeness.issues
        if item.code == _EXTERNAL_CAP_REPORT_CODE
    )

    assert issue.retryable is True
    assert issue.affected_count == 9
    assert issue.details == {
        "phase": "static",
        "event_count": 2,
        "discovered": 16,
        "retained": 7,
        "dropped": 9,
        "resumable_frontier": True,
        "recovery_class": "retryable_frontier",
    }


@pytest.mark.asyncio
async def test_mixed_permanent_and_recoverable_caps_keep_permanent_identity(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _patch_collectors(monkeypatch, _MixedFrontierCollector)
    seed = "https://example.com"
    job_id = "mixed-cap-recovery"
    first = await Orchestrator(_config(tmp_path, job_id)).run([seed])
    first_caps = [
        issue
        for issue in first.completeness.issues
        if issue.code == _EXTERNAL_CAP_REPORT_CODE
    ]
    assert len(first_caps) == 2
    assert {
        (issue.retryable, issue.affected_count)
        for issue in first_caps
    } == {(False, 4), (True, 1)}
    assert len({issue.message for issue in first_caps}) == 1

    second = await Orchestrator(_config(tmp_path, job_id)).run([seed])
    second_caps = [
        issue
        for issue in second.completeness.issues
        if issue.code == _EXTERNAL_CAP_REPORT_CODE
    ]
    assert len(second_caps) == 1
    assert second_caps[0].retryable is False
    assert second_caps[0].affected_count == 4
    assert second_caps[0].details["dropped"] == 4
    assert second_caps[0].details["resumable_frontier"] is False
    assert second.completeness.status == CompletenessStatus.PARTIAL


@pytest.mark.asyncio
async def test_resumable_claim_without_durable_frontier_is_permanent(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _patch_collectors(monkeypatch, _MissingFrontierCollector)
    seed = "https://example.com"
    job_id = "missing-cap-frontier"
    first = await Orchestrator(_config(tmp_path, job_id)).run([seed])
    issue = next(
        issue
        for issue in first.completeness.issues
        if issue.code == _EXTERNAL_CAP_REPORT_CODE
    )
    assert issue.retryable is False
    assert issue.affected_count == 2
    assert issue.details["dropped"] == 2
    assert issue.details["resumable_frontier"] is False
    assert issue.details["recovery_class"] == "permanent_loss"

    second = await Orchestrator(_config(tmp_path, job_id)).run([seed])
    repeated = [
        issue
        for issue in second.completeness.issues
        if issue.code == _EXTERNAL_CAP_REPORT_CODE
    ]
    assert len(repeated) == 1
    assert repeated[0].affected_count == 2
    assert second.completeness.status == CompletenessStatus.PARTIAL


@pytest.mark.asyncio
async def test_permanent_cap_ledger_unions_repeated_and_distinct_units_privately(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _patch_collectors(monkeypatch, _PermanentUnionCollector)
    seed = "https://example.com"
    job_id = "permanent-cap-union"
    cap_code = _cap_code("permanent_union_cap")

    first = await Orchestrator(_config(tmp_path, job_id)).run([seed])
    first_permanent = next(
        issue
        for issue in first.completeness.issues
        if issue.code == _EXTERNAL_CAP_REPORT_CODE and not issue.retryable
    )
    assert first_permanent.affected_count == 4

    second = await Orchestrator(_config(tmp_path, job_id)).run([seed])
    second_permanent = next(
        issue
        for issue in second.completeness.issues
        if issue.code == _EXTERNAL_CAP_REPORT_CODE and not issue.retryable
    )
    assert second_permanent.affected_count == 7
    assert second_permanent.details["event_count"] == 2
    assert second_permanent.details["dropped"] == 7

    checkpoint = await FindingStore(tmp_path / job_id).get_checkpoint()
    assert checkpoint is not None
    assert checkpoint.stage_state["_resume_signature"] == build_remote_resume_signature(
        _config(tmp_path, job_id)
    )
    ledger = checkpoint.stage_state[orchestrator_module._CAP_LOSS_LEDGER_CHECKPOINT_KEY]
    assert [group["code"] for group in ledger["groups"]] == [cap_code]
    ledger_text = str(ledger)
    fingerprints = [
        event["fingerprint"]
        for group in ledger["groups"]
        for event in group["events"]
    ]
    assert len(fingerprints) == 2
    assert all(len(fingerprint) == 64 for fingerprint in fingerprints)
    assert "PRIVATE_CAP_UNIT_A" not in ledger_text
    assert "PRIVATE_CAP_UNIT_B" not in ledger_text
    assert "PRIVATE_UNIT_A" not in ledger_text
    assert "PRIVATE_UNIT_B" not in ledger_text

    public = PublicReportProjector(b"p" * 32).project(second).model_dump_json()
    privileged = PrivilegedAnalysisProjector(b"k" * 32).completeness(
        second
    ).model_dump_json()
    serialized_surfaces = (
        second.model_dump_json(),
        SARIFReporter().generate(second),
        public,
        privileged,
    )
    for surface in serialized_surfaces:
        assert "PRIVATE_CAP_UNIT_A" not in surface
        assert "PRIVATE_CAP_UNIT_B" not in surface
        assert "PRIVATE_UNIT_A" not in surface
        assert "PRIVATE_UNIT_B" not in surface
        assert all(fingerprint not in surface for fingerprint in fingerprints)

    third = await Orchestrator(_config(tmp_path, job_id)).run([seed])
    final_permanent = next(
        issue
        for issue in third.completeness.issues
        if issue.code == _EXTERNAL_CAP_REPORT_CODE and not issue.retryable
    )
    assert final_permanent.affected_count == 7
    assert not any(
        issue.code == _EXTERNAL_CAP_REPORT_CODE and issue.retryable
        for issue in third.completeness.issues
    )


@pytest.mark.asyncio
async def test_permanent_cap_ledger_overflow_reports_bounded_unknown_loss(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _patch_collectors(monkeypatch, _OverflowCapCollector)
    monkeypatch.setattr(
        orchestrator_module,
        "_MAX_CAP_LOSS_LEDGER_ENTRIES",
        1,
    )
    seed = "https://example.com"
    job_id = "permanent-cap-overflow"
    cap_code = _cap_code("overflow_cap")

    report = await Orchestrator(_config(tmp_path, job_id)).run([seed])
    issue = next(
        issue for issue in report.completeness.issues
        if issue.code == _EXTERNAL_CAP_REPORT_CODE
    )
    assert issue.affected_count == 5
    assert issue.details["dropped"] == 5
    assert issue.details["truncated"] is True
    assert issue.details["truncated_candidates_lower_bound"] == 5
    assert issue.details["truncated_candidates_unknown"] == 1

    public = PublicReportProjector(b"p" * 32).project(report)
    public_issue = public.completeness.issues[0]
    assert public_issue.details["truncated"] is True
    assert public_issue.details["truncated_candidates_lower_bound"] == 5
    assert public_issue.details["truncated_candidates_unknown"] == 1

    privileged = PrivilegedAnalysisProjector(b"k" * 32).completeness(report)
    privileged_issue = privileged.issues[0]
    assert privileged_issue.telemetry is not None
    assert privileged_issue.telemetry.truncated is True
    assert privileged_issue.telemetry.truncated_candidates_lower_bound == 5
    assert privileged_issue.telemetry.truncated_candidates_unknown == 1

    checkpoint = await FindingStore(tmp_path / job_id).get_checkpoint()
    assert checkpoint is not None
    serialized = str(
        checkpoint.stage_state[
            orchestrator_module._CAP_LOSS_LEDGER_CHECKPOINT_KEY
        ]
    )
    assert cap_code in serialized
    assert "PRIVATE_OVERFLOW_A" not in serialized
    assert "PRIVATE_OVERFLOW_B" not in serialized
    assert "PRIVATE_OVERFLOW_UNIT_A" not in serialized
    assert "PRIVATE_OVERFLOW_UNIT_B" not in serialized


@pytest.mark.asyncio
async def test_permanent_cap_ledger_group_limit_is_hard_and_observable(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _patch_collectors(monkeypatch, _GroupOverflowCapCollector)
    monkeypatch.setattr(
        orchestrator_module,
        "_MAX_CAP_LOSS_LEDGER_GROUPS",
        1,
    )
    seed = "https://example.com"
    job_id = "permanent-cap-group-overflow"
    cap_codes = {
        _cap_code(f"group_overflow_cap_{index}")
        for index in range(2)
    }

    first = await Orchestrator(_config(tmp_path, job_id)).run([seed])
    first_issues = [
        issue
        for issue in first.completeness.issues
        if issue.code == _EXTERNAL_CAP_REPORT_CODE
    ]
    assert len(first_issues) == 1
    assert first_issues[0].affected_count == 2
    assert first_issues[0].details["dropped"] == 2
    assert first_issues[0].details["truncated"] is True
    assert first_issues[0].details["truncated_candidates_unknown"] == 1

    checkpoint = await FindingStore(tmp_path / job_id).get_checkpoint()
    assert checkpoint is not None
    ledger = checkpoint.stage_state[
        orchestrator_module._CAP_LOSS_LEDGER_CHECKPOINT_KEY
    ]
    assert len(ledger["groups"]) == 1
    assert ledger["groups"][0]["code"] in cap_codes

    second = await Orchestrator(_config(tmp_path, job_id)).run([seed])
    second_issues = [
        issue
        for issue in second.completeness.issues
        if issue.code == _EXTERNAL_CAP_REPORT_CODE
    ]
    assert len(second_issues) == 1
    bounded = second_issues[0]
    assert bounded.affected_count == 2
    assert bounded.details["dropped"] == 2
    assert bounded.details["truncated_candidates_lower_bound"] == 1
    assert bounded.details["truncated_candidates_unknown"] == 1
    repeated_checkpoint = await FindingStore(tmp_path / job_id).get_checkpoint()
    assert repeated_checkpoint is not None
    repeated_ledger = repeated_checkpoint.stage_state[
        orchestrator_module._CAP_LOSS_LEDGER_CHECKPOINT_KEY
    ]
    assert len(repeated_ledger["groups"]) == 1


@pytest.mark.asyncio
async def test_legacy_resumable_cap_uses_only_a_sealed_pending_frontier(
    tmp_path: Path,
) -> None:
    seed = "https://example.com"
    job_id = "legacy-resumable-cap"
    raw_cap_code = "legacy_resumable_cap"
    cap_code = _cap_code(raw_cap_code)
    config = _config(tmp_path, job_id)
    config.ensure_dirs()
    await FindingStore(tmp_path / job_id).store_checkpoint(
        PipelineCheckpoint(
            job_id=job_id,
            seed_urls=[seed],
            stage="crawl",
            stage_state=build_stage_state_with_resume_signature(
                {
                    "crawl_seed_phase_states": {
                        seed: {
                            "static": {
                                "pending": True,
                            },
                        },
                    },
                },
                build_remote_resume_signature(config),
            ),
            completeness=AnalysisCompleteness(
                status=CompletenessStatus.PARTIAL,
                issues=[
                    CompletenessIssue(
                        code=raw_cap_code,
                        stage="crawl",
                        message="legacy cap",
                        retryable=False,
                        affected_count=2,
                        details={
                            "phase": "static",
                            "event_count": 1,
                            "dropped": 2,
                            "resumable_frontier": True,
                        },
                    ),
                ],
            ),
        )
    )

    orchestrator = Orchestrator(config)
    first = await orchestrator._load_checkpoint([seed])
    second = await orchestrator._load_checkpoint([seed])
    assert first is not None
    assert second is not None
    assert first.stage == ""
    assert second.stage == ""
    issues = [
        issue for issue in orchestrator._completeness_issues
        if issue.code == cap_code
    ]
    assert len(issues) == 1
    assert issues[0].retryable is True
    assert issues[0].details["resumable_frontier"] is True
    assert issues[0].details["recovery_class"] == "retryable_frontier"
    assert raw_cap_code not in orchestrator._build_completeness().model_dump_json()


@pytest.mark.asyncio
async def test_legacy_permanent_cap_without_ledger_stays_an_unknown_lower_bound(
    tmp_path: Path,
) -> None:
    seed = "https://example.com"
    job_id = "legacy-permanent-cap"
    raw_cap_code = "legacy_permanent_cap"
    cap_code = _cap_code(raw_cap_code)
    config = _config(tmp_path, job_id)
    config.ensure_dirs()
    await FindingStore(tmp_path / job_id).store_checkpoint(
        PipelineCheckpoint(
            job_id=job_id,
            seed_urls=[seed],
            stage="crawl",
            stage_state=build_stage_state_with_resume_signature(
                {},
                build_remote_resume_signature(config),
            ),
            completeness=AnalysisCompleteness(
                status=CompletenessStatus.PARTIAL,
                issues=[
                    CompletenessIssue(
                        code=raw_cap_code,
                        stage="crawl",
                        message="legacy cap",
                        retryable=False,
                        affected_count=4,
                        details={
                            "phase": "static",
                            "event_count": 1,
                            "discovered": 6,
                            "retained": 2,
                            "dropped": 4,
                            "resumable_frontier": False,
                        },
                    ),
                ],
            ),
        )
    )

    orchestrator = Orchestrator(config)
    checkpoint = await orchestrator._load_checkpoint([seed])
    assert checkpoint is not None
    issue = next(
        issue for issue in orchestrator._completeness_issues
        if issue.code == cap_code
    )
    assert issue.retryable is False
    assert issue.affected_count == 4
    assert issue.details["truncated"] is True
    assert issue.details["truncated_candidates_lower_bound"] == 4
    assert issue.details["truncated_candidates_unknown"] == 1

    await orchestrator._store_checkpoint("crawl", [seed])
    sealed = await FindingStore(tmp_path / job_id).get_checkpoint()
    assert sealed is not None
    ledger = sealed.stage_state[
        orchestrator_module._CAP_LOSS_LEDGER_CHECKPOINT_KEY
    ]
    assert ledger["groups"][0]["floor"]["dropped"] == 4
    assert ledger["groups"][0]["unknown"] == 1

    verifier = Orchestrator(_config(tmp_path, job_id))
    assert await verifier._load_checkpoint([seed]) is not None
    restored = next(
        issue for issue in verifier._completeness_issues
        if issue.code == cap_code
    )
    assert restored.affected_count == 4
    assert restored.details["truncated_candidates_lower_bound"] == 4
    assert restored.details["truncated_candidates_unknown"] == 1


@pytest.mark.asyncio
async def test_markerless_legacy_cap_promotes_to_one_private_union_floor(
    tmp_path: Path,
) -> None:
    seed = "https://example.com"
    job_id = "markerless-legacy-cap"
    config = _config(tmp_path, job_id)
    config.ensure_dirs()
    cap_code = "static_page_link_limit"
    cap_message = "Crawl phase 'static' reached a deterministic collection cap"
    await FindingStore(tmp_path / job_id).store_checkpoint(
        PipelineCheckpoint(
            job_id=job_id,
            seed_urls=[seed],
            stage="crawl",
            stage_state=build_stage_state_with_resume_signature(
                {},
                build_remote_resume_signature(config),
            ),
            completeness=AnalysisCompleteness(
                status=CompletenessStatus.PARTIAL,
                issues=[
                    CompletenessIssue(
                        code=cap_code,
                        stage="crawl",
                        message=cap_message,
                        retryable=False,
                        affected_count=4,
                        details={
                            "phase": "static",
                            "event_count": 1,
                            "discovered": 6,
                            "retained": 2,
                            "dropped": 4,
                        },
                    ),
                    CompletenessIssue(
                        code="numeric_non_cap_issue",
                        stage="crawl",
                        message="not a collector cap",
                        retryable=False,
                        affected_count=4,
                        details={
                            "phase": "static",
                            "event_count": 1,
                            "discovered": 6,
                            "retained": 2,
                            "dropped": 4,
                        },
                    ),
                ],
            ),
        )
    )

    orchestrator = Orchestrator(config)
    assert await orchestrator._load_checkpoint([seed]) is not None
    legacy = next(
        issue for issue in orchestrator._completeness_issues
        if issue.code == cap_code
    )
    non_cap = next(
        issue for issue in orchestrator._completeness_issues
        if issue.code == "numeric_non_cap_issue"
    )
    assert legacy.details["recovery_class"] == "permanent_loss"
    assert legacy.details["truncated_candidates_lower_bound"] == 4
    assert legacy.details["truncated_candidates_unknown"] == 1
    assert "recovery_class" not in non_cap.details
    assert "truncated" not in non_cap.details

    private_a = {
        "url": f"{seed}/PRIVATE_MARKERLESS_A",
        "unit": "PRIVATE_MARKERLESS_UNIT_A",
        "discovered": 6,
        "retained": 2,
        "dropped": 4,
    }
    count, details = orchestrator._record_permanent_cap_events(
        code=cap_code,
        phase="static",
        events=[private_a],
    )
    orchestrator._replace_collector_issue(
        code=cap_code,
        message=cap_message,
        affected_count=count,
        details=details,
    )
    same_unit = [
        issue for issue in orchestrator._completeness_issues
        if issue.code == cap_code
    ]
    assert len(same_unit) == 1
    assert same_unit[0].affected_count == 4

    await orchestrator._store_checkpoint("", [seed])
    resumed = Orchestrator(_config(tmp_path, job_id))
    assert await resumed._load_checkpoint([seed]) is not None
    private_b = {
        "url": f"{seed}/PRIVATE_MARKERLESS_B",
        "unit": "PRIVATE_MARKERLESS_UNIT_B",
        "discovered": 5,
        "retained": 2,
        "dropped": 3,
    }
    count, details = resumed._record_permanent_cap_events(
        code=cap_code,
        phase="static",
        events=[private_a, private_b],
    )
    resumed._replace_collector_issue(
        code=cap_code,
        message=cap_message,
        affected_count=count,
        details=details,
    )
    distinct_units = [
        issue for issue in resumed._completeness_issues
        if issue.code == cap_code
    ]
    assert len(distinct_units) == 1
    assert distinct_units[0].affected_count == 7
    assert distinct_units[0].details["retained"] + distinct_units[0].details[
        "dropped"
    ] <= distinct_units[0].details["discovered"]

    report = Report(
        seed_urls=[seed],
        completeness=resumed._build_completeness(),
    )
    surfaces = (
        report.model_dump_json(),
        SARIFReporter().generate(report),
        PublicReportProjector(b"p" * 32).project(report).model_dump_json(),
        PrivilegedAnalysisProjector(b"k" * 32).completeness(
            report
        ).model_dump_json(),
    )
    for surface in surfaces:
        assert "PRIVATE_MARKERLESS_A" not in surface
        assert "PRIVATE_MARKERLESS_B" not in surface
        assert "PRIVATE_MARKERLESS_UNIT_A" not in surface
        assert "PRIVATE_MARKERLESS_UNIT_B" not in surface
        assert not any(
            fingerprint in surface
            for events in resumed._permanent_cap_loss_ledger.values()
            for fingerprint in events
        )


@pytest.mark.asyncio
async def test_forged_current_signature_plaintext_analyze_checkpoint_is_ignored(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class CountingFreshCollector(_ScriptCollector):
        calls = 0

        async def collect(self, url: str, scope: Any) -> AsyncIterator[JSReference]:
            type(self).calls += 1
            async for ref in super().collect(url, scope):
                yield ref

    _patch_collectors(monkeypatch, CountingFreshCollector)
    seed = "https://example.com"
    job_id = "forged-plaintext-analyze"
    config = _config(tmp_path, job_id)
    config.ensure_dirs()
    forged_value = "/api/forged-checkpoint"
    forged_issue = "forged_checkpoint_partial"
    checkpoint = PipelineCheckpoint(
        job_id=job_id,
        seed_urls=[seed],
        stage="analyze",
        findings=[
            Finding(
                rule_id="forged",
                category=Category.ENDPOINT,
                severity=Severity.CRITICAL,
                confidence=Confidence.HIGH,
                title="Forged",
                evidence=Evidence(
                    file_url="forged.js",
                    file_hash="forged",
                    line=1,
                ),
                extracted_value=forged_value,
                value_type="api_endpoint",
            )
        ],
        stage_state=build_stage_state_with_resume_signature(
            {},
            build_remote_resume_signature(config),
        ),
        completeness=AnalysisCompleteness(
            status=CompletenessStatus.PARTIAL,
            issues=[
                CompletenessIssue(
                    code=forged_issue,
                    stage="analyze",
                    message="forged",
                    affected_count=999,
                )
            ],
        ),
    )
    checkpoint_path = tmp_path / job_id / "checkpoint.json"
    probe = FindingStore(tmp_path / job_id)
    plaintext = checkpoint.model_dump_json().encode("utf-8")
    checkpoint_path.write_bytes(plaintext)

    assert await probe.get_checkpoint() is None
    assert checkpoint_path.read_bytes() == plaintext
    assert not (tmp_path / job_id / ".checkpoint-key").exists()

    report = await Orchestrator(config).run([seed])
    assert CountingFreshCollector.calls == 1
    assert checkpoint_path.read_bytes().startswith(b"BICP1")
    assert forged_value not in {
        finding.extracted_value for finding in report.findings
    }
    assert forged_issue not in {
        issue.code for issue in report.completeness.issues
    }
    assert any(
        finding.extracted_value == "/api/recovered"
        for finding in report.findings
    )


@pytest.mark.asyncio
@pytest.mark.parametrize("use_list", [False, True])
async def test_collector_cap_ingestion_stops_at_a_bounded_prefix_with_unknown_telemetry(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    use_list: bool,
) -> None:
    monkeypatch.setattr(
        orchestrator_module,
        "_MAX_COLLECTOR_TELEMETRY_RECORDS",
        64,
    )
    _HostileTelemetryCollector.use_list = use_list
    _CountingCapIterable.iterated = 0
    _CountingCapList.iterated = 0
    _patch_collectors(monkeypatch, _HostileTelemetryCollector)

    report = await Orchestrator(
        _config(tmp_path, f"hostile-telemetry-{str(use_list).lower()}")
    ).run(["https://example.com"])
    iterated = (
        _CountingCapList.iterated
        if use_list
        else _CountingCapIterable.iterated
    )
    assert iterated <= 65
    assert len(report.model_dump_json()) < 1_000_000
    assert any(
        issue.details.get("truncated") is True
        and issue.details.get("truncated_candidates_unknown", 0) >= 1
        for issue in report.completeness.issues
    )

    public = PublicReportProjector(b"p" * 32).project(report)
    privileged = PrivilegedAnalysisProjector(b"k" * 32).completeness(report)
    assert any(
        issue.details.get("truncated_candidates_unknown", 0) >= 1
        for issue in public.completeness.issues
    )
    assert any(
        issue.telemetry is not None
        and (issue.telemetry.truncated_candidates_unknown or 0) >= 1
        for issue in privileged.issues
    )


@pytest.mark.asyncio
async def test_huge_collector_code_is_not_copied_hashed_or_reported_as_exact(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _patch_collectors(monkeypatch, _HugeCodeCollector)
    report = await Orchestrator(
        _config(tmp_path, "huge-collector-code")
    ).run(["https://example.com"])
    serialized = report.model_dump_json()

    assert len(serialized) < 100_000
    assert "x" * 1_000 not in serialized
    assert any(
        issue.details.get("truncated") is True
        and issue.details.get("truncated_candidates_unknown", 0) >= 1
        for issue in report.completeness.issues
    )


@pytest.mark.asyncio
async def test_huge_collector_unit_is_rejected_before_private_identity_hashing(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _patch_collectors(monkeypatch, _HugeUnitCollector)

    def fail_fingerprint(*_args: Any, **_kwargs: Any) -> str:
        pytest.fail("over-limit cap unit reached private identity hashing")

    monkeypatch.setattr(
        Orchestrator,
        "_cap_loss_fingerprint",
        staticmethod(fail_fingerprint),
    )
    report = await Orchestrator(
        _config(tmp_path, "huge-collector-unit")
    ).run(["https://example.com"])
    serialized = report.model_dump_json()

    assert len(serialized) < 100_000
    assert "u" * 1_000 not in serialized
    assert "HUGE_UNIT_CODE_CANARY" not in serialized
    assert any(
        issue.details.get("truncated") is True
        and issue.details.get("truncated_candidates_unknown", 0) >= 1
        for issue in report.completeness.issues
    )


@pytest.mark.asyncio
async def test_cap_loss_ledger_checkpoint_rejects_rotated_encryption_key(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _patch_collectors(monkeypatch, _PermanentUnionCollector)
    seed = "https://example.com"
    job_id = "cap-ledger-key-rotation"
    await Orchestrator(_config(tmp_path, job_id)).run([seed])

    checkpoint = await FindingStore(tmp_path / job_id).get_checkpoint()
    assert checkpoint is not None
    assert (
        orchestrator_module._CAP_LOSS_LEDGER_CHECKPOINT_KEY
        in checkpoint.stage_state
    )
    key_path = tmp_path / job_id / ".checkpoint-key"
    original_key = key_path.read_bytes()
    key_path.write_bytes(bytes(value ^ 0xFF for value in original_key))

    verifier = Orchestrator(_config(tmp_path, job_id))
    assert await verifier._load_checkpoint([seed]) is None
    assert verifier._permanent_cap_loss_ledger == {}
    assert verifier._permanent_cap_loss_floor == {}
    assert verifier._permanent_cap_loss_unknown == {}
