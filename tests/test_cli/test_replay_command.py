"""The `replay` command: generation only, outside the cache, with no credential in the output.

`replay` reads an authenticated stored report the way `render` does and writes shell material.
What is pinned here is the command's boundaries -- it starts no collection, refuses an output
inside the cache directory, and the files it writes keep LF endings so the material runs.
"""

from __future__ import annotations

import asyncio
import json
from datetime import datetime, timezone
from pathlib import Path

from click.testing import CliRunner

import bundleInspector.cli as cli
from bundleInspector.reporter.replay_bundle import COOKIE_ENV, TOKEN_ENV
from bundleInspector.storage.finding_store import FindingStore
from bundleInspector.storage.job_repository import JobRepository
from bundleInspector.storage.models import (
    Category,
    Confidence,
    Evidence,
    Finding,
    Report,
    ScanTarget,
    Severity,
)

_SECRET = "Bearer eyJhbGciOiJIUzI1NiJ9.REALTOKENVALUE"


def _report() -> Report:
    stamp = datetime(2026, 12, 10, tzinfo=timezone.utc)
    contract = {
        "url": "https://api.acme.io/v1/me",
        "method": "POST",
        "confidence": "high",
        "headers": {"Authorization": _SECRET, "Content-Type": "application/json"},
        "body": {"kind": "json", "raw_preview": '{"id":1}', "shape": {}},
        "query_params": {},
        "content_type": None,
        "notes": [],
    }
    return Report(
        id="11111111-1111-4111-8111-111111111111",
        job_id="22222222-2222-4222-8222-222222222222",
        created_at=stamp,
        completed_at=stamp,
        seed_urls=["https://app.example.com/"],
        targets=[
            ScanTarget(
                id="t-aaaaaaaaaaaa", key="https://app.example.com", label="app.example.com",
                origin="https://app.example.com", status="complete",
            )
        ],
        findings=[
            Finding(
                id="33333333-3333-4333-8333-333333333333",
                rule_id="endpoint-detector",
                category=Category.ENDPOINT,
                severity=Severity.INFO,
                confidence=Confidence.HIGH,
                title="API Endpoint: POST https://api.acme.io/v1/me",
                description="",
                evidence=Evidence(
                    file_url="https://app.example.com/main.js", file_hash="a" * 64, line=1,
                ),
                extracted_value="https://api.acme.io/v1/me",
                value_type="api_endpoint",
                target_ids=["t-aaaaaaaaaaaa"],
                metadata={"request_contract": contract},
            )
        ],
    )


def _seed(tmp_path: Path) -> tuple[Path, Report]:
    report = _report()
    cache = tmp_path / "cache"
    JobRepository(cache).register_owner(report.job_id, "local")
    asyncio.run(FindingStore(cache / report.job_id).store_report(report))
    return cache, report


def _invoke(cache: Path, report: Report, output: Path, *extra: str):
    return CliRunner().invoke(cli.main, [
        "replay", "--cache-dir", str(cache), "--job-id", report.job_id,
        "--report-id", report.id, "--output", str(output), *extra,
    ])


def test_replay_writes_grouped_material_without_a_credential(tmp_path: Path) -> None:
    cache, report = _seed(tmp_path)
    output = tmp_path / "material"
    result = _invoke(cache, report, output)
    assert result.exit_code == 0, result.output

    written = sorted(path.name for path in output.iterdir())
    assert written == ["replay-manifest.json", "replay-t-aaaaaaaaaaaa.sh"]

    material = (output / "replay-t-aaaaaaaaaaaa.sh").read_bytes().decode("utf-8")
    assert "REALTOKENVALUE" not in material
    assert f'-H "Authorization: ${TOKEN_ENV}"' in material
    assert f'-b "${COOKIE_ENV}"' in material
    # LF endings, whatever the host: the material is a shell script.
    assert b"\r\n" not in (output / "replay-t-aaaaaaaaaaaa.sh").read_bytes()

    manifest = json.loads((output / "replay-manifest.json").read_text(encoding="utf-8"))
    assert manifest["report_id"] == report.id
    assert manifest["generated_requests"] == 1

    # The command says what the material needs before it can run, and that it ran nothing.
    # Console output is line-wrapped, so compare on collapsed whitespace.
    printed = " ".join(result.output.split())
    assert COOKIE_ENV in printed
    assert "nothing in it is run by the scanner" in printed


def test_replay_refuses_an_output_inside_the_cache_directory(tmp_path: Path) -> None:
    cache, report = _seed(tmp_path)
    result = _invoke(cache, report, cache / "inside")
    assert result.exit_code != 0
    assert not (cache / "inside").exists()
    # The message never echoes persisted source text.
    assert "REALTOKENVALUE" not in result.output


def test_replay_starts_no_collection(tmp_path: Path, monkeypatch) -> None:
    cache, report = _seed(tmp_path)

    def forbidden(*_args: object, **_kwargs: object) -> None:
        raise AssertionError("replay generation started a scan")

    monkeypatch.setattr(cli.BundleInspector, "scan", forbidden)
    result = _invoke(cache, report, tmp_path / "material")
    assert result.exit_code == 0, result.output


def test_replay_reports_a_report_with_no_replayable_contract(tmp_path: Path) -> None:
    report = _report()
    report.findings[0].metadata = {}
    cache = tmp_path / "cache"
    JobRepository(cache).register_owner(report.job_id, "local")
    asyncio.run(FindingStore(cache / report.job_id).store_report(report))

    output = tmp_path / "material"
    result = _invoke(cache, report, output)
    assert result.exit_code != 0
    assert "no replayable request contract" in result.output
    assert not output.exists()


def test_replay_quiet_suppresses_the_message_but_still_writes(tmp_path: Path) -> None:
    cache, report = _seed(tmp_path)
    output = tmp_path / "material"
    result = _invoke(cache, report, output, "--quiet")
    assert result.exit_code == 0, result.output
    assert result.output.strip() == ""
    assert (output / "replay-t-aaaaaaaaaaaa.sh").is_file()
