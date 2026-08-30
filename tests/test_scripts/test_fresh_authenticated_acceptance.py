"""Offline safety contracts for the fresh authenticated acceptance harness."""

from __future__ import annotations

import importlib.util
import os
import subprocess
import sys
from pathlib import Path

import pytest

SCRIPT_PATH = (
    Path(__file__).resolve().parents[2]
    / "scripts"
    / "run_fresh_authenticated_acceptance.py"
)
SPEC = importlib.util.spec_from_file_location(
    "fresh_authenticated_acceptance_script",
    SCRIPT_PATH,
)
assert SPEC is not None and SPEC.loader is not None
SCRIPT_MODULE = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = SCRIPT_MODULE
SPEC.loader.exec_module(SCRIPT_MODULE)

AcceptanceSetupError = SCRIPT_MODULE.AcceptanceSetupError
_build_exact_origin_config = SCRIPT_MODULE._build_exact_origin_config
_credential_subjects = SCRIPT_MODULE._credential_subjects
_file_contains_subjects = SCRIPT_MODULE._file_contains_subjects
_is_generated_staging_child = SCRIPT_MODULE._is_generated_staging_child
_parse_cookie_header = SCRIPT_MODULE._parse_cookie_header
_raw_free_exception_frames = SCRIPT_MODULE._raw_free_exception_frames
_raw_free_scan_diagnostics = SCRIPT_MODULE._raw_free_scan_diagnostics
_render_summary = SCRIPT_MODULE._render_summary
_runtime_observation_is_valid = SCRIPT_MODULE._runtime_observation_is_valid
_safe_auth_snapshot_state = SCRIPT_MODULE._safe_auth_snapshot_state

_TARGET_URL = "https://app.synthetic.example.test/editor"
_EXPECTED_ORIGIN = "https://app.synthetic.example.test"
_EXPECTED_HOST = "app.synthetic.example.test"


def test_cli_requires_execute_and_refuses_existing_output_before_stdin(
    tmp_path: Path,
) -> None:
    env = os.environ.copy()
    env["PYTHONPATH"] = str(Path(__file__).resolve().parents[2] / "src")
    common = [
        "--target-url",
        _TARGET_URL,
        "--expected-origin",
        _EXPECTED_ORIGIN,
        "--expected-host",
        _EXPECTED_HOST,
    ]
    missing_execute = subprocess.run(
        [
            sys.executable,
            str(SCRIPT_PATH),
            *common,
            "--output-dir",
            str(tmp_path / "missing"),
        ],
        cwd=SCRIPT_PATH.parents[1],
        env=env,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        check=False,
        timeout=30,
    )
    existing = tmp_path / "existing"
    existing.mkdir()
    refuses_existing = subprocess.run(
        [
            sys.executable,
            str(SCRIPT_PATH),
            "--execute",
            *common,
            "--output-dir",
            str(existing),
        ],
        cwd=SCRIPT_PATH.parents[1],
        env=env,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        check=False,
        timeout=30,
    )
    empty_cookie_output = tmp_path / "empty-cookie"
    empty_cookie = subprocess.run(
        [
            sys.executable,
            str(SCRIPT_PATH),
            "--execute",
            *common,
            "--output-dir",
            str(empty_cookie_output),
        ],
        cwd=SCRIPT_PATH.parents[1],
        env=env,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        check=False,
        timeout=30,
    )

    assert missing_execute.returncode == 1
    assert "execute_flag_required" in missing_execute.stdout
    assert missing_execute.stderr == ""
    assert refuses_existing.returncode == 1
    assert "output_directory_already_exists" in refuses_existing.stdout
    assert refuses_existing.stderr == ""
    assert empty_cookie.returncode == 1
    assert "cookie_header_size_invalid" in empty_cookie.stdout
    assert empty_cookie.stderr == ""
    assert not empty_cookie_output.exists()
    assert not list(tmp_path.glob("..empty-cookie.fresh-auth-staging-*"))


def test_exact_origin_config_disallows_subdomains_and_third_party_assets(
    tmp_path: Path,
) -> None:
    config = _build_exact_origin_config(
        target_url=_TARGET_URL,
        expected_origin=_EXPECTED_ORIGIN,
        expected_host=_EXPECTED_HOST,
        cache_dir=tmp_path / "cache",
        temp_dir=tmp_path / "temp",
        output_path=tmp_path / "report.html",
        job_id="fresh-synthetic-job",
    )

    scope = config["scope"]
    assert scope["allowed_domains"] == [_EXPECTED_HOST]
    assert scope["include_subdomains"] is False
    assert scope["third_party_policy"] == "skip"
    assert "*" not in str(scope["allowed_domains"])
    assert config["output"]["format"] == "html"


def test_cookie_parser_accepts_only_nonempty_well_formed_pairs() -> None:
    assert _parse_cookie_header(
        "synthetic_session=VALUE_ONE; locale=en-US"
    ) == {
        "synthetic_session": "VALUE_ONE",
        "locale": "en-US",
    }


@pytest.mark.parametrize(
    "header",
    [
        "",
        "   ",
        "missing_equals",
        "=VALUE",
        "name=",
        "synthetic_session=",
        "name=VALUE;;other=VALUE",
        "name=VALUE\rInjected=VALUE",
        "name=VALUE\nInjected=VALUE",
        "name=VALUE\x00",
    ],
)
def test_cookie_parser_rejects_empty_control_or_malformed_input_without_echo(
    header: str,
) -> None:
    synthetic_subject = "SYNTHETIC_COOKIE_SUBJECT_DO_NOT_RENDER"
    candidate = f"{header}; secret={synthetic_subject}" if header else header

    with pytest.raises(AcceptanceSetupError) as caught:
        _parse_cookie_header(candidate)

    assert synthetic_subject not in str(caught.value)
    assert synthetic_subject not in repr(caught.value)


def test_credential_subjects_include_auth_and_sentinel_but_skip_public_url() -> None:
    raw = b"synthetic_session=PRIVATE_SESSION_VALUE; redirect=https://public.example.test/"
    subjects = _credential_subjects(
        raw,
        {
            "synthetic_session": "PRIVATE_SESSION_VALUE",
            "redirect": "https://public.example.test/",
            SCRIPT_MODULE._SENTINEL_COOKIE_NAME: "BI-NONCREDENTIAL-SYNTHETIC-SENTINEL",
        },
    )

    assert raw in subjects
    assert b"PRIVATE_SESSION_VALUE" in subjects
    assert b"BI-NONCREDENTIAL-SYNTHETIC-SENTINEL" in subjects
    assert b"https://public.example.test/" not in subjects


def test_bounded_file_scanner_finds_subject_across_block_boundary(
    tmp_path: Path,
) -> None:
    subject = b"SYNTHETIC_CROSS_BOUNDARY_SUBJECT_0123456789"
    observable = tmp_path / "observable.bin"
    observable.write_bytes(b"x" * ((1024 * 1024) - 5) + subject + b"tail")

    assert _file_contains_subjects(observable, (subject,)) is True
    assert _file_contains_subjects(observable, (b"ABSENT_SYNTHETIC_SUBJECT",)) is False


def test_summary_renderer_is_raw_free_and_rejects_secret_bearing_payload() -> None:
    subject = b"SYNTHETIC_SUMMARY_COOKIE_SUBJECT"
    rendered = _render_summary(
        {"passed": True, "cookie_count": 2, "leak_match_count": 0},
        (subject,),
    )

    assert subject not in rendered.encode("utf-8")

    with pytest.raises(AcceptanceSetupError) as caught:
        _render_summary({"diagnostic": subject.decode("ascii")}, (subject,))

    assert subject not in str(caught.value).encode("utf-8")


def test_scan_diagnostics_retains_only_raw_free_terminal_categories() -> None:
    credential = "SYNTHETIC_PRIVATE_COOKIE_VALUE_0123456789"
    diagnostics = _raw_free_scan_diagnostics(
        (
            f"untrusted detail: {credential}\n"
            "Analysis complete; report publication failed\n"
            "Recovery code: report_persistence_failed\n"
        ).encode()
    )

    assert diagnostics == {
        "analysis_publication_failed": True,
        "requested_output_failed": False,
        "recovery_codes": ["report_persistence_failed"],
    }
    assert credential not in repr(diagnostics)


def test_exception_frames_exclude_message_and_local_values() -> None:
    credential = "SYNTHETIC_PRIVATE_EXCEPTION_VALUE_0123456789"

    try:
        raise FileNotFoundError(credential)
    except FileNotFoundError as exception:
        frames = _raw_free_exception_frames(exception)

    assert frames
    assert frames[-1]["file"] == Path(__file__).name
    assert frames[-1]["function"] == "test_exception_frames_exclude_message_and_local_values"
    assert isinstance(frames[-1]["line"], int)
    assert credential not in repr(frames)


def test_persisted_auth_snapshot_accepts_only_redaction_or_bounded_metadata() -> None:
    assert _safe_auth_snapshot_state("***redacted***") == "redacted"
    assert (
        _safe_auth_snapshot_state(
            {"auth_configured": True, "types": ["cookies"]},
        )
        == "metadata"
    )
    assert _safe_auth_snapshot_state("SYNTHETIC_PRIVATE_COOKIE_VALUE") == "invalid"
    assert _safe_auth_snapshot_state({"auth_configured": False, "types": []}) == "invalid"


def test_zero_request_runtime_observation_is_valid_and_bounded() -> None:
    assert (
        _runtime_observation_is_valid(
            {"state": "collected", "observed_request_count": 0},
        )
        is True
    )
    assert (
        _runtime_observation_is_valid(
            {"state": "collected", "observed_request_count": -1},
        )
        is False
    )
    assert _runtime_observation_is_valid({"state": "unavailable"}) is False


def test_cleanup_guard_accepts_only_generated_direct_child(tmp_path: Path) -> None:
    output_dir = tmp_path / "fresh-evidence"
    generated = output_dir.parent / f".bi-fa-{'1a' * 16}"

    assert _is_generated_staging_child(generated, output_dir) is True
    assert _is_generated_staging_child(output_dir, output_dir) is False
    assert _is_generated_staging_child(output_dir.parent, output_dir) is False
    assert _is_generated_staging_child(output_dir / generated.name, output_dir) is False
    assert (
        _is_generated_staging_child(
            output_dir.parent
            / f".unrelated-bi-fa-{'1a' * 16}",
            output_dir,
        )
        is False
    )
