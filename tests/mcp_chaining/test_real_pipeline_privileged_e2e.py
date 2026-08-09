"""Real scan/analyze producers joined to the served privileged MCP surface."""

from __future__ import annotations

import json
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any

import pytest

from bundleInspector.cli import _run_local_analysis
from bundleInspector.config import Config, CrawlerConfig
from bundleInspector.core.orchestrator import Orchestrator
from bundleInspector.core.report_context import dashboard_analysis_ref, dashboard_finding_ref
from bundleInspector.core.report_finalizer import is_canonical_report
from bundleInspector.core.runtime_observation import runtime_observation_marker
from bundleInspector.mcp_server.privileged.config_security import (
    create_config_key,
    write_signed_config,
)
from bundleInspector.mcp_server.privileged.runtime import load_privileged_runtime
from bundleInspector.mcp_server.privileged.server import create_privileged_server
from bundleInspector.mcp_server.privileged.startup_config import (
    STARTUP_PAYLOAD_SCHEMA_VERSION,
    PrivilegedStartupConfig,
    materialize_startup_config_bindings,
)
from bundleInspector.reporter.dashboard_reporter import DashboardReporter
from bundleInspector.storage.job_repository import JobRepository
from bundleInspector.storage.models import Category, Finding, JSAsset, JSReference, Report
from tests.mcp_chaining.wire_helpers import success_data

_PASSIVE_TOOLS = [
    "list_authorized_analyses",
    "get_analysis_manifest",
    "query_findings",
    "get_finding_context",
]
_COLLABORATION_TOOLS = ["create_validation_handoff"]


class _RemoteStaticCollector:
    """Network-free static discovery double; every later stage remains production code."""

    asset_url = ""

    def __init__(self, *_args: object, **_kwargs: object) -> None:
        self.retryable_failures: list[dict[str, object]] = []
        self.terminal_failures: list[dict[str, object]] = []

    async def __aenter__(self) -> _RemoteStaticCollector:
        return self

    async def __aexit__(self, *_args: object) -> None:
        return None

    async def collect(self, url: str, _scope: object) -> AsyncIterator[JSReference]:
        yield JSReference(url=self.asset_url, initiator=url, load_context=url)


class _EmptyJSReferenceIterator:
    def __aiter__(self) -> _EmptyJSReferenceIterator:
        return self

    async def __anext__(self) -> JSReference:
        raise StopAsyncIteration


class _EmptyManifestCollector(_RemoteStaticCollector):
    def collect(self, _url: str, _scope: object) -> AsyncIterator[JSReference]:
        return _EmptyJSReferenceIterator()


def _config(cache_dir: Path, job_id: str) -> Config:
    config = Config(
        cache_dir=cache_dir,
        temp_dir=cache_dir / "tmp",
        job_id=job_id,
        crawler=CrawlerConfig(
            max_depth=0,
            use_headless=False,
            rate_limit=0,
            max_retries=0,
            retry_delay=0,
        ),
    )
    config.parser.beautify = False
    config.parser.resolve_sourcemaps = False
    config.ensure_dirs()
    return config


def _endpoint_finding(report: Report, expected_value: str) -> Finding:
    return next(
        finding
        for finding in report.findings
        if finding.category is Category.ENDPOINT and finding.extracted_value == expected_value
    )


def _dashboard_model(report: Report) -> dict[str, Any]:
    html = DashboardReporter().generate(report)
    marker = '<script id="bundleInspector-dashboard-model" type="application/json">'
    start = html.index(marker) + len(marker)
    end = html.index("</script>", start)
    decoded = json.loads(html[start:end])
    assert isinstance(decoded, dict)
    return decoded


def _decode_tool_result(result: Any) -> dict[str, Any]:
    return success_data(result)


async def _write_runtime_config(
    cache_dir: Path,
    *,
    report: Report,
    analysis_kind: str,
    local_target_mappings: list[dict[str, object]],
) -> tuple[Path, Path]:
    analysis = {
        "raw_key": report.job_id,
        "report_id": report.id,
        "analysis_kind": analysis_kind,
    }
    key_path = cache_dir / f"{analysis_kind}-privileged-config.key"
    config_path = cache_dir / f"{analysis_kind}-privileged-config.json"
    key = create_config_key(key_path)
    profile = PrivilegedStartupConfig.model_validate(
        {
            "schema_version": STARTUP_PAYLOAD_SCHEMA_VERSION,
            "cache_dir": str(cache_dir),
            "passive": {
                "grant": {
                    "principal_id": "local",
                    "tier": "passive-privileged",
                    "analysis_ids": [report.job_id],
                    "permitted_tools": _PASSIVE_TOOLS,
                    "expiry_epoch_seconds": 1_000,
                    "nonce": f"{analysis_kind}-passive-nonce",
                    "policy_revision": f"{analysis_kind}-passive-policy-v1",
                },
                "analyses": [analysis],
            },
            "collaboration": {
                "grant": {
                    "principal_id": "local",
                    "tier": "collaboration-privileged",
                    "analysis_ids": [report.job_id],
                    "permitted_tools": _COLLABORATION_TOOLS,
                    "expiry_epoch_seconds": 900,
                    "nonce": f"{analysis_kind}-collaboration-nonce",
                    "policy_revision": f"{analysis_kind}-collaboration-policy-v1",
                },
                "analyses": [
                    {
                        **analysis,
                        "scope_claim_ref": f"{analysis_kind}-scope",
                        "scope_claim_revision": f"{analysis_kind}-scope-v1",
                        "allowed_producer_modes": ["passive_observation"],
                        "local_target_mappings": local_target_mappings,
                    }
                ],
            },
        }
    )
    bound = await materialize_startup_config_bindings(
        profile,
        master_config_key=key,
    )
    write_signed_config(
        bound.model_dump(mode="json"),
        path=config_path,
        key=key,
    )
    return config_path, key_path


async def _assert_persisted_producer_report(
    cache_dir: Path,
    report: Report,
    *,
    runtime_state: str,
) -> Report:
    assert report.job_id
    assert report.findings
    assert is_canonical_report(report)
    marker = runtime_observation_marker(report)
    assert marker is not None
    assert marker["state"] == runtime_state

    repository = JobRepository(cache_dir)
    assert report.id in await repository.list_report_ids(report.job_id, "local")
    stored = await repository.get_report(report.job_id, "local", report_id=report.id)
    assert stored is not None
    assert is_canonical_report(stored)
    assert runtime_observation_marker(stored) == marker
    assert stored.summary.total_findings == len(stored.findings)
    return stored


async def _assert_served_exact_report(
    cache_dir: Path,
    *,
    report: Report,
    later_report: Report,
    finding: Finding,
    analysis_kind: str,
    local_target_mappings: list[dict[str, object]],
) -> dict[str, Any]:
    memory = pytest.importorskip("mcp.shared.memory")
    dashboard = _dashboard_model(report)
    analysis_ref = dashboard_analysis_ref(report)
    finding_ref = dashboard_finding_ref(report, finding)
    assert dashboard["meta"]["ai_analysis_ref"] == analysis_ref
    fragment_refs = {
        fragment["ai_finding_ref"] for fragment in dashboard["fragments"].values()
    }
    assert finding_ref in fragment_refs

    config_path, key_path = await _write_runtime_config(
        cache_dir,
        report=report,
        analysis_kind=analysis_kind,
        local_target_mappings=local_target_mappings,
    )
    runtime = load_privileged_runtime(config_path, key_path=key_path, clock=lambda: 100)
    assert runtime.startup.passive_analyses[0].report_id == report.id
    assert runtime.collaboration is not None
    server = create_privileged_server(runtime.passive, runtime.collaboration)

    report_path = cache_dir / report.job_id / "reports" / f"{report.id}.json"
    report_bytes = report_path.read_bytes()
    async with memory.create_connected_server_and_client_session(server) as client:
        listed = _decode_tool_result(
            await client.call_tool(
                "list_authorized_analyses",
                {"dashboard_analysis_ref": analysis_ref},
            )
        )["analyses"]
        assert len(listed) == 1
        assert listed[0]["dashboard_analysis_ref"] == analysis_ref

        # Both reports are production-pipeline outputs for the same job. The authenticated report_id
        # pin must prevent a newer report/dashboard reference from drifting into this conversation.
        later = _decode_tool_result(
            await client.call_tool(
                "list_authorized_analyses",
                {"dashboard_analysis_ref": dashboard_analysis_ref(later_report)},
            )
        )["analyses"]
        assert later == []

        analysis_id = listed[0]["analysis_id"]
        manifest = _decode_tool_result(
            await client.call_tool("get_analysis_manifest", {"analysis_id": analysis_id})
        )
        revision = manifest["ref"]["analysis_revision"]
        external_validation = next(
            item
            for item in manifest["feature_availability"]
            if item["feature"] == "external_validation"
        )
        assert external_validation == {
            "feature": "external_validation",
            "state": "not_collected",
            "reason_code": "collaboration_evidence_not_collected",
        }
        queried = _decode_tool_result(
            await client.call_tool(
                "query_findings",
                {
                    "analysis_id": analysis_id,
                    "dashboard_finding_ref": finding_ref,
                    "expected_analysis_revision": revision,
                },
            )
        )["findings"]
        assert len(queried) == 1
        assert queried[0]["dashboard_finding_ref"] == finding_ref
        context = _decode_tool_result(
            await client.call_tool(
                "get_finding_context",
                {
                    "analysis_id": analysis_id,
                    "finding_id": queried[0]["finding_id"],
                    "expected_analysis_revision": revision,
                },
            )
        )
        validation = next(
            item for item in context["links"] if item["component"] == "validation"
        )
        assert {
            key: value
            for key, value in validation.items()
            if key != "evidence_ref"
        } == {
            "component": "validation",
            "state": "not_collected",
            "reason_code": "collaboration_evidence_not_collected",
            "anchor": None,
        }
        evidence_ref = validation["evidence_ref"]
        assert {
            "analysis_id": evidence_ref["analysis_id"],
            "analysis_revision": evidence_ref["analysis_revision"],
            "projection_revision": evidence_ref["projection_revision"],
        } == {
            "analysis_id": context["analysis_ref"]["analysis_id"],
            "analysis_revision": context["analysis_ref"]["analysis_revision"],
            "projection_revision": context["analysis_ref"]["projection_revision"],
        }
        assert evidence_ref["finding_id"] == context["summary"]["finding_id"]
        assert evidence_ref["asset_ref"] == context["summary"]["asset_ref"]
        assert evidence_ref["coordinate_space"] is None
        assert evidence_ref["span"] is None
        assert len(evidence_ref["scoped_evidence_digest"]) == 64
        assert set(evidence_ref["scoped_evidence_digest"]) <= set("0123456789abcdef")

        handoff = _decode_tool_result(
            await client.call_tool(
                "create_validation_handoff",
                {
                    "analysis_id": analysis_id,
                    "finding_refs": [queried[0]["finding_id"]],
                    "observation_requirements": ["response_metadata"],
                    "expected_analysis_revision": revision,
                    "idempotency_key": f"{analysis_kind}-real-pipeline-handoff",
                    "ttl_seconds": 300,
                },
            )
        )

    assert report_path.read_bytes() == report_bytes
    assert handoff["orchestration"] == "host_mediated_only"
    assert handoff["authority"] == "non_authorizing"
    assert handoff["analysis_ref"]["analysis_revision"] == revision
    runtime.close()
    return handoff


@pytest.mark.asyncio
async def test_real_local_analysis_reaches_exact_signed_served_mcp(tmp_path: Path) -> None:
    cache_dir = tmp_path / "cache"
    first_path = tmp_path / "app.js"
    first_path.write_text('fetch("/api/account");', encoding="utf-8")
    first = await _run_local_analysis(
        paths=[str(first_path)],
        recursive=False,
        include_json=False,
        verbose=False,
        quiet=True,
        config=_config(cache_dir, "real-local-job"),
    )
    stored_first = await _assert_persisted_producer_report(
        cache_dir,
        first,
        runtime_state="not_collected",
    )
    first_finding = _endpoint_finding(stored_first, "/api/account")

    later_path = tmp_path / "later.js"
    later_path.write_text('fetch("/api/later");', encoding="utf-8")
    later = await _run_local_analysis(
        paths=[str(later_path)],
        recursive=False,
        include_json=False,
        verbose=False,
        quiet=True,
        config=_config(cache_dir, "real-local-job"),
    )
    stored_later = await _assert_persisted_producer_report(
        cache_dir,
        later,
        runtime_state="not_collected",
    )
    assert stored_later.id != stored_first.id

    matching_asset = next(
        asset
        for asset in stored_first.assets
        if asset.content_hash == first_finding.evidence.file_hash
    )
    handoff = await _assert_served_exact_report(
        cache_dir,
        report=stored_first,
        later_report=stored_later,
        finding=first_finding,
        analysis_kind="local",
        local_target_mappings=[
            {
                "selector": {"content_hash": matching_asset.content_hash},
                "target_url": "https://staging.example/static/app.js",
                "canonical_target_ref": "real-local-staging-app",
                "observation_mode": "passive_observation",
                "issued_at": 1,
                "expires_at": 800,
            }
        ],
    )
    mapping = handoff["subjects"][0]["asset_binding"]["target_mapping"]
    assert mapping["verification_state"] == "server_verified_signed"
    assert mapping["target"]["ascii_host"] == "staging.example"


@pytest.mark.asyncio
async def test_real_remote_orchestrator_reaches_exact_signed_served_mcp(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    cache_dir = tmp_path / "cache"
    monkeypatch.setattr(
        "bundleInspector.core.orchestrator.is_url_safe",
        lambda _url, resolve_dns=True, allow_private_ips=False: (True, "OK"),
    )
    monkeypatch.setattr(
        "bundleInspector.core.orchestrator.StaticCollector",
        _RemoteStaticCollector,
    )
    monkeypatch.setattr(
        "bundleInspector.core.orchestrator.ManifestCollector",
        _EmptyManifestCollector,
    )

    async def run_remote(asset_url: str, source: bytes) -> Report:
        _RemoteStaticCollector.asset_url = asset_url
        orchestrator = Orchestrator(_config(cache_dir, "real-remote-job"))

        async def download(ref: JSReference) -> JSAsset:
            assert ref.url == asset_url
            asset = JSAsset(
                url=ref.url,
                content=source,
                size=len(source),
                initiator=ref.initiator,
                load_context=ref.load_context,
                load_method=ref.method,
            )
            asset.compute_hash()
            return asset

        monkeypatch.setattr(orchestrator, "_download_js", download)
        return await orchestrator.run(["https://target.example"])

    first = await run_remote(
        "https://target.example/static/app.js",
        b'fetch("/api/account");',
    )
    stored_first = await _assert_persisted_producer_report(
        cache_dir,
        first,
        runtime_state="not_collected",
    )
    first_finding = _endpoint_finding(stored_first, "/api/account")

    later = await run_remote(
        "https://target.example/static/later.js",
        b'fetch("/api/later");',
    )
    stored_later = await _assert_persisted_producer_report(
        cache_dir,
        later,
        runtime_state="not_collected",
    )
    assert stored_later.id != stored_first.id

    handoff = await _assert_served_exact_report(
        cache_dir,
        report=stored_first,
        later_report=stored_later,
        finding=first_finding,
        analysis_kind="remote",
        local_target_mappings=[],
    )
    binding = handoff["subjects"][0]["asset_binding"]
    assert binding["target_mapping"] is None
    assert binding["target"]["ascii_host"] == "target.example"
    assert binding["target"]["normalized_path"] == "/static/app.js"
