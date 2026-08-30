"""Safety-focused tests for the explicit WP-LSR-10 incident acceptance harness."""

from __future__ import annotations

import asyncio
import importlib.util
import os
import socket
import subprocess
import sys
import webbrowser
from pathlib import Path

import pytest

SCRIPT_PATH = Path(__file__).resolve().parents[2] / "scripts" / "run_wp_lsr_10_acceptance.py"
SPEC = importlib.util.spec_from_file_location("wp_lsr_10_acceptance_script", SCRIPT_PATH)
assert SPEC is not None and SPEC.loader is not None
SCRIPT_MODULE = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = SCRIPT_MODULE
SPEC.loader.exec_module(SCRIPT_MODULE)

GuardCounts = SCRIPT_MODULE.GuardCounts
_compile_secret_pattern = SCRIPT_MODULE._compile_secret_pattern
_file_contains_secret = SCRIPT_MODULE._file_contains_secret
_is_publication_mutable = SCRIPT_MODULE._is_publication_mutable
_process_rss_bytes = SCRIPT_MODULE._process_rss_bytes
_publication_guards = SCRIPT_MODULE._publication_guards


def test_secret_scan_finds_a_subject_across_read_boundary(tmp_path: Path) -> None:
    subject = b"SYNTHETIC_WP_LSR_10_SECRET_123456789"
    path = tmp_path / "observable.bin"
    path.write_bytes(b"x" * (1024 * 1024 - 8) + subject + b"tail")

    assert _file_contains_secret(
        path,
        _compile_secret_pattern((subject,)),
        max_subject_bytes=len(subject),
    )


def test_publication_guards_block_external_side_effects() -> None:
    counts = GuardCounts()

    with _publication_guards(counts):
        assert asyncio.run(asyncio.sleep(0, result="local-event-loop")) == "local-event-loop"
        assert counts.network == 0
        with pytest.raises(AssertionError, match="network"):
            socket.create_connection(("127.0.0.1", 1))
        with pytest.raises(AssertionError, match="browser"):
            webbrowser.open("https://synthetic.invalid")
        with pytest.raises(AssertionError, match="subprocess"):
            subprocess.run(["synthetic-command"], check=False)

    assert counts == GuardCounts(network=1, browser=1, subprocess=1, pipeline=0)


@pytest.mark.skipif(os.name != "nt", reason="Windows acceptance meter")
def test_windows_rss_meter_reports_the_current_process() -> None:
    assert _process_rss_bytes() > 0


@pytest.mark.parametrize(
    "relative",
    [
        "reports/.latest-report-head",
        "publication-attempts/attempt.json",
        ".publication-attempt-key",
        ".report-head-key",
        ".bundleinspector-lock-37",
    ],
)
def test_publication_mutable_allowlist_accepts_only_contract_paths(relative: str) -> None:
    assert _is_publication_mutable(relative)
    assert not _is_publication_mutable("checkpoint.json")
    assert not _is_publication_mutable("artifacts/asset.json")
    assert not _is_publication_mutable(".bundleinspector-lock-not-hex")
