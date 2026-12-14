"""F01 §6: the scan command's multi-target options and how they pick the scan path.

One target -- or ``--target-mode single`` -- takes the unchanged single-job path with the URLs
exactly as given; two or more targets run one sub-job each (F01 §8) and merge them.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from click.testing import CliRunner

import bundleInspector.cli as cli
from bundleInspector.config import Config
from bundleInspector.core.multi_target import MAX_PARENT_JOB_ID_CHARS
from bundleInspector.core.targets import TargetPlan
from bundleInspector.storage.models import Report


class _Capture:
    def __init__(self, monkeypatch: pytest.MonkeyPatch) -> None:
        self.single: list[tuple[list[str], Config]] = []
        self.multi: list[tuple[TargetPlan, Config, int]] = []

        async def run_scan(urls: list[str], config: Config, *_args: Any, **_kwargs: Any) -> Report:
            self.single.append((list(urls), config))
            return Report(seed_urls=list(urls))

        async def run_multi(
            plan: TargetPlan, config: Config, _quiet: bool, *, concurrency: int, **_kwargs: Any,
        ) -> Report:
            self.multi.append((plan, config, concurrency))
            return Report(seed_urls=plan.seed_urls)

        monkeypatch.setattr(cli, "_run_scan", run_scan)
        monkeypatch.setattr(cli, "_run_multi_target_scan", run_multi)


def _invoke(tmp_path: Path, *args: str, stdin: str | None = None) -> Any:
    config = tmp_path / "config.json"
    config.write_text(json.dumps({"cache_dir": str(tmp_path / "cache")}), encoding="utf-8")
    return CliRunner().invoke(cli.main, [
        "scan", *args, "--quiet", "--no-headless", "--config", str(config),
        "--format", "json", "--output", str(tmp_path / "out.json"),
    ], input=stdin)


def test_one_origin_keeps_the_single_job_path_and_its_urls(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    capture = _Capture(monkeypatch)
    result = _invoke(tmp_path, "https://a.example/b", "https://a.example/a")
    assert result.exit_code == 0, result.output
    assert capture.multi == []
    ((urls, config),) = capture.single
    # As given, in the given order: the single-job path is unchanged.
    assert urls == ["https://a.example/b", "https://a.example/a"]
    assert config.scope.allowed_domains == ["*.a.example", "a.example"]


def test_target_mode_single_scans_every_origin_as_one_job(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    capture = _Capture(monkeypatch)
    result = _invoke(tmp_path, "https://a.example/", "https://b.example/", "--target-mode", "single")
    assert result.exit_code == 0, result.output
    ((urls, config),) = capture.single
    assert urls == ["https://a.example/", "https://b.example/"]
    assert config.scope.allowed_domains == ["*.a.example", "a.example", "*.b.example", "b.example"]


def test_two_origins_run_the_multi_target_scan(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    capture = _Capture(monkeypatch)
    result = _invoke(
        tmp_path, "https://a.example/", "https://b.example/",
        "--scope", "*.partner.example", "--target-concurrency", "3", "--target-group", "Team",
    )
    assert result.exit_code == 0, result.output
    assert capture.single == []
    ((plan, config, concurrency),) = capture.multi
    assert concurrency == 3
    assert [(target.label, target.group) for target in plan.targets] == [
        ("a.example", "Team"), ("b.example", "Team"),
    ]
    # Each target's sub-job adds its own seed domains; the parent keeps the user's scope only.
    assert config.scope.allowed_domains == ["*.partner.example"]


def test_a_targets_file_and_standard_input_add_targets(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    capture = _Capture(monkeypatch)
    targets = tmp_path / "targets.txt"
    targets.write_text("# list\nhttps://b.example/\tB site\nhttps://c.example/\n", encoding="utf-8")
    assert _invoke(tmp_path, "https://a.example/", "--targets-file", str(targets)).exit_code == 0
    assert _invoke(
        tmp_path, "--targets-file", "-", stdin="https://b.example/\nhttps://c.example/\n",
    ).exit_code == 0
    first, second = (plan for plan, _config, _concurrency in capture.multi)
    assert [target.label for target in first.targets] == ["a.example", "B site", "c.example"]
    assert [target.label for target in second.targets] == ["b.example", "c.example"]


def test_a_targets_file_with_one_target_scans_its_urls_as_one_job(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    capture = _Capture(monkeypatch)
    targets = tmp_path / "targets.txt"
    targets.write_text("https://a.example/x\nhttps://a.example/x#top\n", encoding="utf-8")
    assert _invoke(tmp_path, "--targets-file", str(targets)).exit_code == 0
    ((urls, _config),) = capture.single
    assert urls == ["https://a.example/x"]


@pytest.mark.parametrize(
    ("args", "message"),
    [
        ((), "Missing argument"),
        (("not a url",), "No valid http(s) target URL"),
        (("https://a.example/", "--target-concurrency", "9"), "--target-concurrency"),
        (("https://a.example/", "--target-mode", "host"), "--target-mode"),
        (("--targets-file", "missing.txt"), "cannot be read"),
    ],
)
def test_invalid_target_input_is_a_usage_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, args: tuple[str, ...], message: str,
) -> None:
    capture = _Capture(monkeypatch)
    result = _invoke(tmp_path, *args)
    assert result.exit_code == 2
    assert message in result.output
    assert capture.single == [] and capture.multi == []


def test_a_multi_target_job_id_leaves_room_for_sub_job_ids(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    capture = _Capture(monkeypatch)
    long_id = "j" * (MAX_PARENT_JOB_ID_CHARS + 1)
    result = _invoke(tmp_path, "https://a.example/", "https://b.example/", "--job-id", long_id)
    assert result.exit_code == 2
    assert "--job-id" in result.output
    # The single-job path keeps its own (longer) limit.
    assert _invoke(tmp_path, "https://a.example/", "--job-id", long_id).exit_code == 0
    assert len(capture.single) == 1 and capture.multi == []


def test_flat_credentials_across_targets_still_need_the_explicit_flag(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Handoff decision 2 keeps the per-origin credential rule for sub-jobs.
    capture = _Capture(monkeypatch)
    result = _invoke(tmp_path, "https://a.example/", "https://b.example/", "-c", "sid=1")
    assert result.exit_code == 2
    assert "--share-credentials-across-targets" in result.output
    result = _invoke(
        tmp_path, "https://a.example/", "https://b.example/", "-c", "sid=1",
        "--share-credentials-across-targets",
    )
    assert result.exit_code == 0, result.output
    ((_plan, config, _concurrency),) = capture.multi
    assert config.auth.cookies == {"sid": "1"}


def test_scope_overflow_of_one_job_is_a_usage_error_and_targets_avoid_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    # G4: 60 origins need 120 scope patterns in one job; split into targets each needs 2.
    capture = _Capture(monkeypatch)
    urls = [f"https://site{index}.example/" for index in range(60)]
    result = _invoke(tmp_path, *urls, "--target-mode", "single")
    assert result.exit_code == 2
    assert "scope" in result.output
    assert _invoke(tmp_path, *urls).exit_code == 0
    ((plan, _config, _concurrency),) = capture.multi
    assert len(plan.targets) == 60
