from __future__ import annotations

import asyncio
import hmac
import json
from pathlib import Path
from typing import Any

import pytest
from pydantic import ValidationError

import bundleInspector.mcp_server.privileged.startup_config as startup_config_module
from bundleInspector.core.report_context import dashboard_analysis_ref
from bundleInspector.core.report_finalizer import finalize_report
from bundleInspector.mcp_server.contract.analysis import AnalysisKind
from bundleInspector.mcp_server.privileged.config_cli import main as config_cli_main
from bundleInspector.mcp_server.privileged.config_security import (
    load_config_key,
    load_signed_config,
)
from bundleInspector.mcp_server.privileged.grant import GrantTier, PrivilegedGrant
from bundleInspector.mcp_server.privileged.projector import PrivilegedAnalysisProjector
from bundleInspector.mcp_server.privileged.runtime import BoundJobReportLoader
from bundleInspector.mcp_server.privileged.service import (
    PassiveAnalysisBinding,
    PassiveMCPService,
)
from bundleInspector.mcp_server.privileged.startup_config import (
    STARTUP_PAYLOAD_SCHEMA_VERSION,
    PrivilegedStartupConfig,
    StartupAnalysisConfig,
    StartupConfigError,
    derive_startup_runtime_keys,
)
from bundleInspector.storage.atomic import atomic_write_bytes
from bundleInspector.storage.finding_store import (
    FindingStore,
    latest_report_head_path,
    report_commit_head_path,
    report_head_key_path,
)
from bundleInspector.storage.job_repository import JobRepository
from bundleInspector.storage.models import (
    Category,
    Confidence,
    Evidence,
    Finding,
    Report,
    Severity,
)

MASTER_KEY = b"m" * 32
PRINCIPAL = "alice"
POLICY = "policy-v1"


def _report(job_id: str, report_id: str, *, value: str) -> Report:
    report = Report(
        id=report_id,
        job_id=job_id,
        seed_urls=["https://example.com"],
        findings=[
            Finding(
                rule_id="endpoint-detector",
                category=Category.ENDPOINT,
                severity=Severity.INFO,
                confidence=Confidence.HIGH,
                title=f"Endpoint {value}",
                evidence=Evidence(
                    file_url="https://example.com/app.js",
                    file_hash="a" * 64,
                    line=1,
                ),
                extracted_value=value,
            )
        ],
    )
    finalize_report(report)
    report.compute_summary()
    return report


def _grant(raw_keys: tuple[str, ...]) -> PrivilegedGrant:
    return PrivilegedGrant(
        principal_id=PRINCIPAL,
        tier=GrantTier.PASSIVE,
        analysis_ids=raw_keys,
        permitted_tools=("list_authorized_analyses",),
        expiry_epoch_seconds=2_000,
        nonce="nonce-v1",
        policy_revision=POLICY,
    )


def _payload(cache_dir: Path, raw_key: str, report_id: str) -> dict[str, object]:
    return {
        "schema_version": STARTUP_PAYLOAD_SCHEMA_VERSION,
        "cache_dir": str(cache_dir.resolve()),
        "passive": {
            "grant": _grant((raw_key,)).model_dump(mode="json"),
            "analyses": [
                {
                    "raw_key": raw_key,
                    "report_id": report_id,
                    "analysis_kind": "remote",
                }
            ],
        },
    }


def _collaboration_payload(
    cache_dir: Path,
    raw_key: str,
    report_id: str,
    *,
    dashboard_ref: str,
    analysis_revision: str,
) -> dict[str, object]:
    payload = _payload(cache_dir, raw_key, report_id)
    passive = payload["passive"]
    assert isinstance(passive, dict)
    passive_analyses = passive["analyses"]
    assert isinstance(passive_analyses, list)
    passive_analysis = passive_analyses[0]
    assert isinstance(passive_analysis, dict)
    passive_analysis.update(
        {
            "dashboard_analysis_ref": dashboard_ref,
            "expected_analysis_revision": analysis_revision,
        }
    )
    payload["collaboration"] = {
        "grant": {
            "principal_id": PRINCIPAL,
            "tier": "collaboration-privileged",
            "analysis_ids": [raw_key],
            "permitted_tools": ["get_collaboration_manifest"],
            "expiry_epoch_seconds": 1_900,
            "nonce": "collaboration-nonce-v1",
            "policy_revision": "collaboration-policy-v1",
        },
        "analyses": [
            {
                "raw_key": raw_key,
                "report_id": report_id,
                "analysis_kind": "remote",
                "dashboard_analysis_ref": dashboard_ref,
                "expected_analysis_revision": analysis_revision,
                "scope_claim_ref": "scope-ref-v1",
                "scope_claim_revision": "scope-revision-v1",
            }
        ],
    }
    return payload


def _projector() -> PrivilegedAnalysisProjector:
    keys = derive_startup_runtime_keys(
        MASTER_KEY,
        principal_id=PRINCIPAL,
        passive_policy_revision=POLICY,
        collaboration_policy_revision=None,
    )
    return PrivilegedAnalysisProjector(keys.projector_key)


def test_startup_v2_commitments_are_all_or_none_and_latest_is_not_selectable() -> None:
    assert STARTUP_PAYLOAD_SCHEMA_VERSION == "bundleinspector.privileged-startup/v2"
    fields = {
        "raw_key": "job-1",
        "report_id": "report-1",
        "analysis_kind": "remote",
        "dashboard_analysis_ref": "dashboard-analysis-" + "a" * 32,
        "expected_analysis_revision": "b" * 64,
    }
    binding = StartupAnalysisConfig.model_validate(fields)
    assert binding.dashboard_analysis_ref == fields["dashboard_analysis_ref"]
    assert binding.expected_analysis_revision == fields["expected_analysis_revision"]

    for missing in ("dashboard_analysis_ref", "expected_analysis_revision"):
        malformed = dict(fields)
        del malformed[missing]
        with pytest.raises(ValidationError):
            StartupAnalysisConfig.model_validate(malformed)

    latest = dict(fields)
    latest["report_id"] = None
    with pytest.raises(ValidationError):
        StartupAnalysisConfig.model_validate(latest)


@pytest.mark.asyncio
async def test_sign_materialization_derives_commitments_from_persisted_report(
    tmp_path: Path,
) -> None:
    cache_dir = tmp_path / "cache"
    raw_key = "signed-job"
    report = _report(raw_key, "signed-report", value="/api/signed")
    repository = JobRepository(cache_dir)
    repository.register_owner(raw_key, PRINCIPAL)
    await FindingStore(cache_dir / raw_key).store_report(report)
    materialize = getattr(
        startup_config_module,
        "materialize_startup_config_bindings",
        None,
    )
    assert callable(materialize)

    profile = PrivilegedStartupConfig.model_validate(
        _payload(cache_dir, raw_key, report.id)
    )
    bound = await materialize(profile, master_config_key=MASTER_KEY)
    analysis = bound.passive.analyses[0]
    expected_ref = _projector().analysis_ref(
        report,
        analysis_kind=AnalysisKind.REMOTE,
        raw_analysis_key=raw_key,
    )

    assert analysis.dashboard_analysis_ref == dashboard_analysis_ref(report)
    assert hmac.compare_digest(
        analysis.expected_analysis_revision or "",
        expected_ref.analysis_revision,
    )


@pytest.mark.asyncio
async def test_config_cli_overwrites_supplied_commitments_and_copies_collaboration(
    tmp_path: Path,
) -> None:
    cache_dir = tmp_path / "cache"
    raw_key = "collaboration-job"
    report = _report(raw_key, "collaboration-report", value="/api/collaboration")
    repository = JobRepository(cache_dir)
    repository.register_owner(raw_key, PRINCIPAL)
    await FindingStore(cache_dir / raw_key).store_report(report)
    supplied_ref = "dashboard-analysis-" + "f" * 32
    supplied_revision = "e" * 64
    payload = _collaboration_payload(
        cache_dir,
        raw_key,
        report.id,
        dashboard_ref=supplied_ref,
        analysis_revision=supplied_revision,
    )
    input_path = tmp_path / "startup-input.json"
    key_path = tmp_path / "startup.key"
    output_path = tmp_path / "startup.signed.json"
    atomic_write_bytes(input_path, json.dumps(payload).encode("utf-8"))

    assert (
        await asyncio.to_thread(
            config_cli_main,
            ["init-key", "--key", str(key_path)],
        )
        == 0
    )
    assert (
        await asyncio.to_thread(
            config_cli_main,
            [
                "sign",
                "--key",
                str(key_path),
                "--input",
                str(input_path),
                "--output",
                str(output_path),
            ],
        )
        == 0
    )
    signed = load_signed_config(output_path, key_path=key_path)
    profile = PrivilegedStartupConfig.model_validate(signed)
    passive = profile.passive.analyses[0]
    collaboration = profile.collaboration
    assert collaboration is not None
    collaboration_analysis = collaboration.analyses[0]
    keys = derive_startup_runtime_keys(
        load_config_key(key_path),
        principal_id=PRINCIPAL,
        passive_policy_revision=POLICY,
        collaboration_policy_revision="collaboration-policy-v1",
    )
    expected = PrivilegedAnalysisProjector(keys.projector_key).analysis_ref(
        report,
        analysis_kind=AnalysisKind.REMOTE,
        raw_analysis_key=raw_key,
    )

    assert passive.dashboard_analysis_ref == dashboard_analysis_ref(report)
    assert passive.expected_analysis_revision == expected.analysis_revision
    assert passive.dashboard_analysis_ref != supplied_ref
    assert passive.expected_analysis_revision != supplied_revision
    assert collaboration_analysis.dashboard_analysis_ref == passive.dashboard_analysis_ref
    assert (
        collaboration_analysis.expected_analysis_revision
        == passive.expected_analysis_revision
    )


@pytest.mark.asyncio
async def test_materialization_rejects_unavailable_noncanonical_and_foreign_reports(
    tmp_path: Path,
) -> None:
    materialize = startup_config_module.materialize_startup_config_bindings

    unavailable_dir = tmp_path / "unavailable"
    JobRepository(unavailable_dir).register_owner("missing-job", PRINCIPAL)
    unavailable = PrivilegedStartupConfig.model_validate(
        _payload(unavailable_dir, "missing-job", "missing-report")
    )
    with pytest.raises(StartupConfigError, match="not canonically publishable"):
        await materialize(unavailable, master_config_key=MASTER_KEY)

    noncanonical_dir = tmp_path / "noncanonical"
    noncanonical_repository = JobRepository(noncanonical_dir)
    noncanonical_repository.register_owner("noncanonical-job", PRINCIPAL)
    noncanonical = Report(id="noncanonical-report", job_id="noncanonical-job")
    await FindingStore(noncanonical_dir / "noncanonical-job").store_report(noncanonical)
    noncanonical_profile = PrivilegedStartupConfig.model_validate(
        _payload(
            noncanonical_dir,
            "noncanonical-job",
            noncanonical.id,
        )
    )
    with pytest.raises(StartupConfigError, match="not canonically publishable"):
        await materialize(noncanonical_profile, master_config_key=MASTER_KEY)

    foreign_dir = tmp_path / "foreign"
    foreign_repository = JobRepository(foreign_dir)
    foreign_repository.register_owner("foreign-job", "bob")
    foreign_report = _report("foreign-job", "foreign-report", value="/api/foreign")
    await FindingStore(foreign_dir / "foreign-job").store_report(foreign_report)
    foreign_profile = PrivilegedStartupConfig.model_validate(
        _payload(foreign_dir, "foreign-job", foreign_report.id)
    )
    with pytest.raises(StartupConfigError, match="unavailable"):
        await materialize(foreign_profile, master_config_key=MASTER_KEY)


@pytest.mark.asyncio
async def test_materialization_rejects_owner_authorized_headless_legacy_report(
    tmp_path: Path,
) -> None:
    cache_dir = tmp_path / "cache"
    raw_key = "legacy-job"
    report = _report(raw_key, "legacy-report", value="/api/legacy")
    repository = JobRepository(cache_dir)
    repository.register_owner(raw_key, PRINCIPAL)
    store = FindingStore(cache_dir / raw_key)
    await store.store_report(report)
    report_commit_head_path(cache_dir / raw_key, report.id).unlink()
    latest_report_head_path(cache_dir / raw_key).unlink()
    report_head_key_path(cache_dir / raw_key).unlink()
    assert await repository.get_report(raw_key, PRINCIPAL, report_id=report.id) is not None
    assert (
        await repository.get_report_snapshot(raw_key, PRINCIPAL, report_id=report.id)
        is None
    )
    profile = PrivilegedStartupConfig.model_validate(
        _payload(cache_dir, raw_key, report.id)
    )

    with pytest.raises(StartupConfigError, match="not canonically publishable"):
        await startup_config_module.materialize_startup_config_bindings(
            profile,
            master_config_key=MASTER_KEY,
        )


@pytest.mark.asyncio
async def test_materialization_rejects_duplicate_derived_dashboard_references(
    tmp_path: Path,
) -> None:
    cache_dir = tmp_path / "cache"
    first = _report("job-one", "report-one", value="/api/one")
    second = _report("job-two", "report-two", value="/api/two")
    assert first.dashboard_join_context is not None
    assert first.findings[0].dashboard_join_context is not None
    second.dashboard_join_context = first.dashboard_join_context.model_copy(
        update={"report_id": second.id, "job_id": second.job_id}
    )
    second.findings[0].dashboard_join_context = (
        first.findings[0].dashboard_join_context.model_copy(
            update={"finding_id": second.findings[0].id}
        )
    )
    assert dashboard_analysis_ref(first) == dashboard_analysis_ref(second)
    repository = JobRepository(cache_dir)
    for report in (first, second):
        repository.register_owner(report.job_id, PRINCIPAL)
        await FindingStore(cache_dir / report.job_id).store_report(report)
    raw_keys = (first.job_id, second.job_id)
    payload: dict[str, Any] = {
        "schema_version": STARTUP_PAYLOAD_SCHEMA_VERSION,
        "cache_dir": str(cache_dir.resolve()),
        "passive": {
            "grant": _grant(raw_keys).model_dump(mode="json"),
            "analyses": [
                {
                    "raw_key": report.job_id,
                    "report_id": report.id,
                    "analysis_kind": "remote",
                }
                for report in (first, second)
            ],
        },
    }
    profile = PrivilegedStartupConfig.model_validate(payload)

    with pytest.raises(StartupConfigError, match="references must be unique"):
        await startup_config_module.materialize_startup_config_bindings(
            profile,
            master_config_key=MASTER_KEY,
        )


def test_cross_tier_commitments_and_principal_must_match_passive() -> None:
    cache_dir = Path.cwd().resolve()
    base_ref = "dashboard-analysis-" + "a" * 32
    base_revision = "b" * 64
    for field, value in (
        ("dashboard_analysis_ref", "dashboard-analysis-" + "c" * 32),
        ("expected_analysis_revision", "d" * 64),
    ):
        payload = _collaboration_payload(
            cache_dir,
            "job-1",
            "report-1",
            dashboard_ref=base_ref,
            analysis_revision=base_revision,
        )
        collaboration = payload["collaboration"]
        assert isinstance(collaboration, dict)
        analyses = collaboration["analyses"]
        assert isinstance(analyses, list)
        analyses[0][field] = value
        with pytest.raises(ValidationError, match="exactly match passive"):
            PrivilegedStartupConfig.model_validate(payload)

    payload = _collaboration_payload(
        cache_dir,
        "job-1",
        "report-1",
        dashboard_ref=base_ref,
        analysis_revision=base_revision,
    )
    collaboration = payload["collaboration"]
    assert isinstance(collaboration, dict)
    grant = collaboration["grant"]
    assert isinstance(grant, dict)
    grant["principal_id"] = "mallory"
    with pytest.raises(ValidationError, match="principals must match"):
        PrivilegedStartupConfig.model_validate(payload)


@pytest.mark.asyncio
async def test_bound_loader_rejects_same_id_semantic_overwrite(tmp_path: Path) -> None:
    cache_dir = tmp_path / "cache"
    raw_key = "overwrite-job"
    report = _report(raw_key, "stable-report-id", value="/api/v1")
    repository = JobRepository(cache_dir)
    repository.register_owner(raw_key, PRINCIPAL)
    store = FindingStore(cache_dir / raw_key)
    await store.store_report(report)
    projector = _projector()
    analysis_ref = projector.analysis_ref(
        report,
        analysis_kind=AnalysisKind.REMOTE,
        raw_analysis_key=raw_key,
    )
    binding = StartupAnalysisConfig(
        raw_key=raw_key,
        report_id=report.id,
        analysis_kind=AnalysisKind.REMOTE,
        dashboard_analysis_ref=dashboard_analysis_ref(report),
        expected_analysis_revision=analysis_ref.analysis_revision,
    )
    loader = BoundJobReportLoader(repository, (binding,), projector=projector)

    assert await loader.get_report(raw_key, PRINCIPAL) is not None
    await store.store_report(report.model_copy(deep=True))
    assert await loader.get_report(raw_key, PRINCIPAL) is not None

    changed = report.model_copy(deep=True)
    changed.findings[0].title = "Semantically changed"
    await store.store_report(changed)

    assert await loader.get_report(raw_key, PRINCIPAL) is None


class _CountingLoader:
    def __init__(self, reports: dict[str, Report]) -> None:
        self.reports = reports
        self.calls: list[str] = []

    async def get_report(self, raw_key: str, principal_id: str) -> Report | None:
        self.calls.append(raw_key)
        return self.reports.get(raw_key) if principal_id == PRINCIPAL else None


@pytest.mark.asyncio
async def test_signed_selector_index_loads_one_binding_and_rejects_duplicates() -> None:
    projector = PrivilegedAnalysisProjector(b"k" * 32)
    reports = {
        "job-a": _report("job-a", "report-a", value="/api/a"),
        "job-b": _report("job-b", "report-b", value="/api/b"),
    }
    loader = _CountingLoader(reports)

    def binding(raw_key: str) -> PassiveAnalysisBinding:
        report = reports[raw_key]
        ref = projector.analysis_ref(
            report,
            analysis_kind=AnalysisKind.REMOTE,
            raw_analysis_key=raw_key,
        )
        return PassiveAnalysisBinding(
            raw_key=raw_key,
            analysis_kind=AnalysisKind.REMOTE,
            dashboard_analysis_ref=dashboard_analysis_ref(report),
            expected_analysis_revision=ref.analysis_revision,
        )

    bindings = (binding("job-a"), binding("job-b"))
    service = PassiveMCPService(
        grant=_grant(("job-a", "job-b")),
        projector=projector,
        loader=loader,
        bindings=bindings,
        clock=lambda: 100,
    )
    selected_ref = dashboard_analysis_ref(reports["job-b"])

    page = await service.list_authorized_analyses_page(
        limit=10,
        dashboard_analysis_ref=selected_ref,
    )

    assert [row.dashboard_analysis_ref for row in page.analyses] == [selected_ref]
    assert loader.calls == ["job-b"]

    loader.calls.clear()
    unknown = await service.list_authorized_analyses_page(
        limit=10,
        dashboard_analysis_ref="dashboard-analysis-" + "f" * 32,
    )
    assert unknown.analyses == ()
    assert loader.calls == []

    duplicate = bindings[1].model_copy(
        update={"dashboard_analysis_ref": bindings[0].dashboard_analysis_ref}
    )
    with pytest.raises(ValueError, match="dashboard analysis references must be unique"):
        PassiveMCPService(
            grant=_grant(("job-a", "job-b")),
            projector=projector,
            loader=loader,
            bindings=(bindings[0], duplicate),
            clock=lambda: 100,
        )
