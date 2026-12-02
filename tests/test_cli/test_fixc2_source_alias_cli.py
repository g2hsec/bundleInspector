"""FIX-C2 item (3) end to end: the local ``analyze`` path shows the strongest copy of duplicated content.

``src/config.js`` and a byte-identical ``__tests__/creds.test.js`` are collected as one asset whose
representative is the first path in collection order (here the test copy). The finding keeps that
representative as evidence and carries the strongest location (the source copy) plus the alias sample
through every pipeline variant (legacy, isolated executor, resume, path order) and every reporter
(JSON round trip, SARIF). Credential-shaped values are synthetic fixtures assembled from fragments.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

import bundleInspector.cli as cli
from bundleInspector.config import Config
from bundleInspector.reporter.json_reporter import JSONReporter
from bundleInspector.reporter.sarif_reporter import SARIFReporter
from bundleInspector.storage.models import Category, Report, Severity

_AWS_KEY_ID = "AKIA" + "4HXQ7TZPLM2N8RWK"
_STRIPE_LIVE = "sk" + "_live_" + "51Mz3kLQ8hRt7Yb2VxNcP4sDf9GjKw6Ea"
_SOURCE = f'export const cfg={{accessKeyId:"{_AWS_KEY_ID}",stripe:"{_STRIPE_LIVE}"}};\n'
_KEYS = ("strongest_content_location", "content_alias_urls", "content_alias_count")


def _write(root: Path) -> tuple[Path, Path]:
    source = root / "src" / "config.js"
    test_copy = root / "__tests__" / "creds.test.js"
    for path in (source, test_copy):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(_SOURCE, encoding="utf-8")
    return source, test_copy


def _config(tmp_path: Path, job_id: str, *, isolated: bool = False, resume: bool = False) -> Config:
    config = Config(
        cache_dir=tmp_path / "cache",
        job_id=job_id,
        performance={
            "execution": "isolated" if isolated else "legacy",
            "workers": 1,
            "worker_start_timeout_s": 60.0,
        },
    )
    config.resume = resume
    config.ensure_dirs()
    return config


async def _run(paths: list[Path], config: Config) -> Report:
    report = await cli._run_local_analysis(
        [str(path) for path in paths],
        recursive=True,
        include_json=False,
        verbose=False,
        quiet=True,
        config=config,
    )
    assert isinstance(report, Report)
    return report


def _secret_view(report: Report) -> list[dict[str, Any]]:
    return sorted(
        (
            {
                "value_type": finding.value_type,
                "severity": finding.severity.value,
                "confidence": finding.confidence.value,
                "file_url": finding.evidence.file_url,
                "description": finding.description,
                **{key: finding.metadata.get(key) for key in _KEYS},
            }
            for finding in report.findings
            if finding.category == Category.SECRET
        ),
        key=lambda item: json.dumps(item, sort_keys=True),
    )


@pytest.mark.asyncio
async def test_duplicated_content_shows_its_source_copy(tmp_path: Path) -> None:
    source, test_copy = _write(tmp_path / "repo")
    report = await _run([tmp_path / "repo"], _config(tmp_path, "s4"))

    secrets = [f for f in report.findings if f.category == Category.SECRET]
    assert {(f.value_type, f.severity) for f in secrets} == {
        ("aws_access_key", Severity.CRITICAL),
        ("stripe_secret_key", Severity.CRITICAL),
    }
    for finding in secrets:
        # Evidence stays the analysed representative (first in collection order) ...
        assert finding.evidence.file_url == test_copy.as_uri()
        # ... and the finding names the strongest location and the alias sample.
        assert finding.metadata["strongest_content_location"] == source.as_uri()
        assert finding.metadata["content_alias_urls"] == [source.as_uri()]
        assert finding.metadata["content_alias_count"] == 1
        assert f"Identical content is also at {source.as_uri()}" in finding.description
    # Both locations stay listed as report assets.
    assert {source.as_uri(), test_copy.as_uri()} <= {asset.url for asset in report.assets}


@pytest.mark.asyncio
async def test_reporters_carry_the_strongest_location(tmp_path: Path) -> None:
    source, _test_copy = _write(tmp_path / "repo")
    report = await _run([tmp_path / "repo"], _config(tmp_path, "reporters"))

    exported = json.loads(JSONReporter().generate(report))
    restored = Report.model_validate(exported)
    assert _secret_view(restored) == _secret_view(report)

    for candidate in (report, restored):
        sarif = json.loads(SARIFReporter().generate(candidate))
        messages = [
            location["message"]["text"]
            for result in sarif["runs"][0]["results"]
            if result.get("properties", {}).get("valueType") in {"aws_access_key", "stripe_secret_key"}
            for location in result["locations"]
        ]
        assert len(messages) == 2
        assert all(f"Identical content is also at {source.as_uri()}" in text for text in messages)


@pytest.mark.asyncio
async def test_path_order_changes_the_representative_not_the_strongest_location(
    tmp_path: Path,
) -> None:
    source, test_copy = _write(tmp_path / "repo")
    test_first = await _run([test_copy, source], _config(tmp_path, "test-first"))
    source_first = await _run([source, test_copy], _config(tmp_path, "source-first"))

    for report, representative in ((test_first, test_copy), (source_first, source)):
        secrets = [f for f in report.findings if f.category == Category.SECRET]
        assert {(f.severity, f.evidence.file_url) for f in secrets} == {
            (Severity.CRITICAL, representative.as_uri())
        }
        assert {f.metadata["strongest_content_location"] for f in secrets} == {source.as_uri()}
    assert all(
        "Identical content is also at" not in f.description for f in source_first.findings
    )


@pytest.mark.asyncio
async def test_isolated_executor_and_resume_match_the_legacy_presentation(tmp_path: Path) -> None:
    _write(tmp_path / "repo")
    legacy = await _run([tmp_path / "repo"], _config(tmp_path, "legacy"))
    isolated = await _run([tmp_path / "repo"], _config(tmp_path, "isolated", isolated=True))
    resumed = await _run([tmp_path / "repo"], _config(tmp_path, "legacy", resume=True))
    resumed_isolated = await _run(
        [tmp_path / "repo"],
        _config(tmp_path, "isolated", isolated=True, resume=True),
    )

    expected = _secret_view(legacy)
    assert len(expected) == 2
    for report in (isolated, resumed, resumed_isolated):
        assert _secret_view(report) == expected
