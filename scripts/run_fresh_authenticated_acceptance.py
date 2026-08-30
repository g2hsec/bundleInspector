"""Run one guarded, fresh authenticated scan against an explicitly authorized origin.

Credential material is accepted only as one Cookie header on stdin.  It remains in Python
memory, is never accepted from argv/environment/files, and is treated as a leak subject for all
captured process output and every staged file.
"""

from __future__ import annotations

import argparse
import asyncio
import io
import json
import logging
import re
import secrets
import shutil
import sys
import time
from collections.abc import Sequence
from pathlib import Path
from typing import Any
from unittest import mock
from urllib.parse import urlsplit

from click.testing import CliRunner
from rich.console import Console

REPO_ROOT = Path(__file__).resolve().parents[1]
SRC_ROOT = REPO_ROOT / "src"
if str(SRC_ROOT) not in sys.path:
    sys.path.insert(0, str(SRC_ROOT))

import bundleInspector.cli as cli_module  # noqa: E402
from bundleInspector.config import AuthConfig  # noqa: E402
from bundleInspector.core.runtime_observation import (  # noqa: E402
    canonical_origin_identity,
    runtime_observation_marker,
)
from bundleInspector.storage.job_repository import JobRepository  # noqa: E402
from bundleInspector.storage.models import Report  # noqa: E402

_SCAN_BLOCK_BYTES = 1024 * 1024
_MAX_COOKIE_HEADER_BYTES = 64 * 1024
_MIN_CREDENTIAL_SUBJECT_BYTES = 8
_STAGING_PREFIX = ".bi-fa-"
_SENTINEL_COOKIE_NAME = "__bundleinspector_acceptance_sentinel_v1"
_AUTH_COOKIE_NAME = re.compile(
    r"(?:auth|csrf|grauth|jwt|login|session|sid|token|gac)",
    re.IGNORECASE,
)


class AcceptanceSetupError(RuntimeError):
    """Leak-safe acceptance failure carrying only a closed error code."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target-url", required=True)
    parser.add_argument("--expected-origin", required=True)
    parser.add_argument("--expected-host", required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--execute", action="store_true")
    return parser


def _require(condition: bool, code: str) -> None:
    if not condition:
        raise AcceptanceSetupError(code)


def _canonical_target(
    target_url: str,
    expected_origin: str,
    expected_host: str,
) -> tuple[str, str]:
    try:
        target = urlsplit(target_url)
        expected = urlsplit(expected_origin)
        target_port = target.port
        expected_port = expected.port
    except (TypeError, ValueError, UnicodeError) as exc:
        raise AcceptanceSetupError("invalid_target_authority") from exc
    _require(target.scheme.lower() == "https", "https_target_required")
    _require(not target.username and not target.password, "target_userinfo_forbidden")
    _require(not target.fragment, "target_fragment_forbidden")
    _require(bool(target.hostname), "target_host_required")
    _require(expected.scheme.lower() == "https", "https_origin_required")
    _require(
        not expected.username
        and not expected.password
        and not expected.path.rstrip("/")
        and not expected.query
        and not expected.fragment,
        "expected_origin_must_be_origin_only",
    )
    try:
        target_host = (target.hostname or "").rstrip(".").encode("idna").decode("ascii").lower()
        supplied_host = expected_host.rstrip(".").encode("idna").decode("ascii").lower()
        origin_host = (expected.hostname or "").rstrip(".").encode("idna").decode("ascii").lower()
    except (UnicodeError, ValueError) as exc:
        raise AcceptanceSetupError("invalid_expected_host") from exc
    _require(bool(supplied_host) and "/" not in supplied_host, "invalid_expected_host")
    _require(target_host == supplied_host == origin_host, "target_host_mismatch")
    _require((target_port or 443) == (expected_port or 443), "target_port_mismatch")
    target_origin = canonical_origin_identity(target_url)
    supplied_origin = canonical_origin_identity(expected_origin)
    _require(
        target_origin is not None and target_origin == supplied_origin,
        "target_origin_mismatch",
    )
    return supplied_host, target_origin


def _parse_cookie_header(text: str) -> dict[str, str]:
    """Parse exactly one bounded Cookie header without exposing its fields in errors."""
    try:
        encoded = text.encode("utf-8")
    except UnicodeError as exc:
        raise AcceptanceSetupError("cookie_header_not_utf8") from exc
    _require(0 < len(encoded) <= _MAX_COOKIE_HEADER_BYTES, "cookie_header_size_invalid")
    normalized = text
    if normalized.endswith("\r\n"):
        normalized = normalized[:-2]
    elif normalized.endswith("\n"):
        normalized = normalized[:-1]
    _require("\r" not in normalized and "\n" not in normalized, "multiple_cookie_headers_forbidden")
    if normalized[:7].casefold() == "cookie:":
        normalized = normalized[7:].lstrip()
    _require(bool(normalized), "cookie_header_empty")

    cookies: dict[str, str] = {}
    for part in normalized.split(";"):
        item = part.strip()
        _require(bool(item) and "=" in item, "cookie_header_malformed")
        name, value = item.split("=", 1)
        name = name.strip()
        value = value.strip()
        _require(bool(name) and bool(value) and name not in cookies, "cookie_header_malformed")
        cookies[name] = value
    _require(_SENTINEL_COOKIE_NAME not in cookies, "reserved_cookie_name_present")
    _require(any(_AUTH_COOKIE_NAME.search(name) for name in cookies), "named_auth_cookie_required")
    try:
        AuthConfig(cookies=cookies)
    except Exception as exc:
        raise AcceptanceSetupError("cookie_header_validation_failed") from exc
    return cookies


def _credential_subjects(
    raw_header: bytes,
    cookies: dict[str, str],
) -> tuple[bytes, ...]:
    """Select private cookie subjects without treating public configuration text as a leak."""
    selected: list[bytes] = [raw_header]
    for name, value in cookies.items():
        encoded = value.encode("utf-8")
        normalized = value.casefold()
        obviously_public = normalized.startswith(("http://", "https://", "{")) or normalized.startswith(
            ("chrome:", "edge:", "firefox:")
        )
        high_entropy_private = (
            len(encoded) >= 16
            and len(set(encoded)) >= 8
            and not obviously_public
        )
        if name == _SENTINEL_COOKIE_NAME or _AUTH_COOKIE_NAME.search(name) or high_entropy_private:
            if len(encoded) >= _MIN_CREDENTIAL_SUBJECT_BYTES:
                selected.append(encoded)
    return tuple(dict.fromkeys(subject for subject in selected if subject))


def _build_exact_origin_config(
    *,
    target_url: str,
    expected_origin: str,
    expected_host: str,
    cache_dir: Path,
    temp_dir: Path,
    output_path: Path,
    job_id: str,
) -> dict[str, object]:
    """Return a credential-free config pinned to one exact target host."""
    host, _ = _canonical_target(target_url, expected_origin, expected_host)
    return {
        "scope": {
            "allowed_domains": [host],
            "include_subdomains": False,
            "third_party_policy": "skip",
            "allow_private_ips": False,
        },
        "crawler": {
            "use_headless": True,
            "interactive_clicking": False,
            "block_state_changing_requests": True,
        },
        "output": {
            "format": "html",
            "output_file": str(output_path),
            "include_raw_content": False,
        },
        "cache_dir": str(cache_dir),
        "temp_dir": str(temp_dir),
        "job_id": job_id,
        "resume": False,
        "quiet": True,
        "verbose": False,
    }


def _compile_subject_pattern(subjects: Sequence[bytes]) -> re.Pattern[bytes] | None:
    unique = sorted({subject for subject in subjects if subject}, key=lambda item: (-len(item), item))
    return re.compile(b"|".join(re.escape(subject) for subject in unique)) if unique else None


def _file_contains_subjects(path: Path, subjects: Sequence[bytes]) -> bool:
    pattern = _compile_subject_pattern(subjects)
    if pattern is None:
        return False
    overlap = max(len(subject) for subject in subjects if subject) - 1
    tail = b""
    with path.open("rb") as handle:
        while block := handle.read(_SCAN_BLOCK_BYTES):
            combined = tail + block
            if pattern.search(combined) is not None:
                return True
            tail = combined[-overlap:] if overlap else b""
    return False


def _bytes_contain_subjects(payload: bytes, subjects: Sequence[bytes]) -> bool:
    pattern = _compile_subject_pattern(subjects)
    return pattern is not None and pattern.search(payload) is not None


def _render_summary(payload: dict[str, object], subjects: Sequence[bytes]) -> str:
    rendered = json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=True, allow_nan=False)
    _require(
        not _bytes_contain_subjects(rendered.encode("ascii"), subjects),
        "summary_contains_subject",
    )
    return rendered + "\n"


def _is_generated_staging_child(path: Path, output_dir: Path) -> bool:
    try:
        parent = output_dir.parent.resolve(strict=True)
        candidate_parent = path.parent.resolve(strict=True)
    except (FileNotFoundError, OSError):
        return False
    pattern = re.compile(rf"^{re.escape(_STAGING_PREFIX)}[0-9a-f]{{32}}$")
    return candidate_parent == parent and bool(pattern.fullmatch(path.name))


def _remove_verified_staging(staging: Path, output_dir: Path) -> bool:
    if not _is_generated_staging_child(staging, output_dir):
        return False
    try:
        if staging.is_symlink() or not staging.is_dir():
            return False
        shutil.rmtree(staging)
    except OSError:
        return False
    return not staging.exists()


def _staged_files(staging: Path) -> list[Path]:
    files: list[Path] = []
    for path in staging.rglob("*"):
        if path.is_symlink():
            raise AcceptanceSetupError("staging_symlink_forbidden")
        if path.is_file():
            files.append(path)
    return files


def _raw_free_exception_frames(exception: BaseException) -> list[dict[str, object]]:
    """Return code locations only; never retain exception messages or local values."""
    frames: list[dict[str, object]] = []
    traceback = exception.__traceback__
    while traceback is not None:
        code = traceback.tb_frame.f_code
        function = re.sub(r"[^A-Za-z0-9_<>]", "_", code.co_name)[:80]
        frames.append(
            {
                "file": Path(code.co_filename).name,
                "function": function,
                "line": traceback.tb_lineno,
            }
        )
        traceback = traceback.tb_next
    return frames[-8:]


def _invoke_scan(
    arguments: list[str],
) -> tuple[int, bytes, str | None, str | None, list[dict[str, object]]]:
    rich_output = io.StringIO()
    console = Console(file=rich_output, force_terminal=False, color_system=None, width=120)
    previous_logging_disable = logging.root.manager.disable
    operational_exception_type: str | None = None
    operational_exception_frames: list[dict[str, object]] = []
    original_operational_exit = cli_module._exit_operational_failure

    def capture_operational_failure(label: str, state: Any) -> None:
        nonlocal operational_exception_frames, operational_exception_type
        active_exception = sys.exception()
        if active_exception is not None:
            operational_exception_type = type(active_exception).__name__
            operational_exception_frames = _raw_free_exception_frames(active_exception)
        original_operational_exit(label, state)

    logging.disable(logging.CRITICAL)
    try:
        with (
            mock.patch.object(cli_module, "console", console),
            mock.patch.object(
                cli_module,
                "_exit_operational_failure",
                capture_operational_failure,
            ),
        ):
            result = CliRunner().invoke(cli_module.main, arguments)
    finally:
        logging.disable(previous_logging_disable)
    stderr = getattr(result, "stderr", "")
    streams = (result.output + stderr + rich_output.getvalue()).encode("utf-8", "surrogatepass")
    exception_type = type(result.exception).__name__ if result.exception is not None else None
    return (
        result.exit_code,
        streams,
        exception_type,
        operational_exception_type,
        operational_exception_frames,
    )


def _raw_free_scan_diagnostics(streams: bytes) -> dict[str, object]:
    """Retain only bounded terminal categories and identifier-shaped recovery codes."""
    output = streams.decode("utf-8", "replace")
    lowered = output.lower()
    recovery_codes = sorted(
        {
            match.group(1).lower()
            for match in re.finditer(
                r"\brecovery code:\s*([a-z][a-z0-9_]{0,63})\b",
                output,
                flags=re.IGNORECASE,
            )
        }
    )
    return {
        "analysis_publication_failed": (
            "analysis complete; report publication failed" in lowered
        ),
        "requested_output_failed": (
            "analysis complete; requested output failed" in lowered
        ),
        "recovery_codes": recovery_codes,
    }


def _runtime_egress_counts(checkpoint: Any, expected_origin: str) -> dict[str, object]:
    state = checkpoint.stage_state.get("runtime_observation")
    if not isinstance(state, dict):
        return {"available": False, "dispatched": 0, "allowed": 0, "outside": 0, "invalid": 0}
    records = state.get("request_evidence")
    if not isinstance(records, list):
        records = state.get("dispatched_requests")
    if not isinstance(records, list):
        return {"available": False, "dispatched": 0, "allowed": 0, "outside": 0, "invalid": 0}
    dispatched = allowed = outside = invalid = 0
    for record in records:
        if not isinstance(record, dict):
            invalid += 1
            continue
        evidence = record.get("evidence")
        if evidence is not None and (
            not isinstance(evidence, list) or "request_dispatched" not in evidence
        ):
            continue
        url = record.get("url")
        origin = canonical_origin_identity(url)
        dispatched += 1
        if origin is None:
            invalid += 1
        elif origin == expected_origin:
            allowed += 1
        else:
            outside += 1
    return {
        "available": True,
        "dispatched": dispatched,
        "allowed": allowed,
        "outside": outside,
        "invalid": invalid,
    }


def _safe_auth_snapshot_state(auth: object) -> str:
    if auth == "***redacted***":
        return "redacted"
    if (
        isinstance(auth, dict)
        and auth.get("auth_configured") is True
        and isinstance(auth.get("types"), list)
        and bool(auth["types"])
    ):
        return "metadata"
    return "invalid"


def _runtime_observation_is_valid(marker: object) -> bool:
    if not isinstance(marker, dict) or marker.get("state") != "collected":
        return False
    observed_count = marker.get("observed_request_count")
    return isinstance(observed_count, int) and not isinstance(observed_count, bool) and observed_count >= 0


def _persisted_checks(
    *,
    cache_dir: Path,
    job_id: str,
    target_url: str,
    expected_host: str,
    expected_origin: str,
) -> tuple[dict[str, bool], dict[str, object]]:
    repository = JobRepository(cache_dir)
    report_snapshot = asyncio.run(repository.get_report_snapshot(job_id, "local"))
    checkpoint_snapshot = asyncio.run(repository.get_checkpoint_snapshot(job_id, "local"))
    package_snapshot = asyncio.run(repository.get_report_package_snapshot(job_id, "local"))
    report = report_snapshot[0] if report_snapshot is not None else None
    checkpoint = checkpoint_snapshot[0] if checkpoint_snapshot is not None else None

    storage_format = "authenticated_bounded_v1"
    package_page_count = 0
    package_reconstructed = False
    if package_snapshot is not None:
        package = package_snapshot[0]
        package.validate_pages()
        reconstructed = Report.model_validate_json(package.reconstruct_payload())
        _require(report is not None and reconstructed.id == report.id, "package_report_mismatch")
        storage_format = "authenticated_package_v2"
        package_page_count = len(package.manifest.chunks)
        package_reconstructed = True

    config = report.config if report is not None and isinstance(report.config, dict) else {}
    scope = config.get("scope") if isinstance(config.get("scope"), dict) else {}
    crawler = config.get("crawler") if isinstance(config.get("crawler"), dict) else {}
    auth_snapshot_state = _safe_auth_snapshot_state(config.get("auth"))
    runtime_marker = runtime_observation_marker(report) if report is not None else None
    egress = (
        _runtime_egress_counts(checkpoint, expected_origin)
        if checkpoint is not None
        else {"available": False, "dispatched": 0, "allowed": 0, "outside": 0, "invalid": 0}
    )
    redacted_literal_findings = (
        sum(
            1
            for finding in report.findings
            if finding.extracted_value == "***redacted***"
            or finding.masked_value == "***redacted***"
        )
        if report is not None
        else 0
    )
    checks = {
        "report_authenticated_after_restart": report_snapshot is not None,
        "checkpoint_authenticated_after_restart": checkpoint_snapshot is not None,
        "target_exact_after_restart": report is not None and report.seed_urls == [target_url],
        "scope_exact_after_restart": scope.get("allowed_domains") == [expected_host]
        and scope.get("include_subdomains") is False
        and scope.get("third_party_policy") == "skip",
        "headless_after_restart": crawler.get("use_headless") is True,
        "state_changes_blocked_after_restart": crawler.get("block_state_changing_requests") is True,
        "resume_disabled_after_restart": config.get("resume") is False,
        "credential_snapshot_safe_after_restart": auth_snapshot_state != "invalid",
        "nonzero_assets": report is not None and len(report.assets) > 0,
        "runtime_observation_present": runtime_marker is not None,
        "runtime_observation_valid": _runtime_observation_is_valid(runtime_marker),
        "redacted_literal_findings_zero": redacted_literal_findings == 0,
        "persisted_runtime_egress_within_scope": egress["outside"] == 0 and egress["invalid"] == 0,
        "v2_pages_authenticated_and_reconstructed": package_snapshot is None
        or package_reconstructed,
    }
    metrics: dict[str, object] = {
        "storage_format": storage_format,
        "auth_snapshot_state": auth_snapshot_state,
        "package_page_count": package_page_count,
        "asset_count": len(report.assets) if report is not None else 0,
        "finding_count": len(report.findings) if report is not None else 0,
        "redacted_literal_finding_count": redacted_literal_findings,
        "runtime_observation_state": (
            runtime_marker.get("state") if runtime_marker is not None else "unavailable"
        ),
        "runtime_observed_request_count": (
            runtime_marker.get("observed_request_count") if runtime_marker is not None else 0
        ),
        "persisted_runtime_egress": egress,
    }
    return checks, metrics


def _base_payload(*, passed: bool, error_code: str | None = None) -> dict[str, object]:
    payload: dict[str, object] = {
        "schema": "bundleinspector.fresh_authenticated_acceptance.v1",
        "passed": passed,
    }
    if error_code is not None:
        payload["error_code"] = error_code
    return payload


def _write_failure_after_leak(
    *,
    output_dir: Path,
    staging_removed: bool,
    subjects: Sequence[bytes],
) -> dict[str, object]:
    output_dir.mkdir(parents=False, exist_ok=False)
    payload = _base_payload(passed=False, error_code="credential_subject_leak_detected")
    payload["leak_scan"] = {
        "subject_match_count": 1,
        "staging_removed": staging_removed,
    }
    rendered = _render_summary(payload, subjects)
    (output_dir / "fresh-authenticated-summary.json").write_text(
        rendered, encoding="utf-8", newline="\n"
    )
    return payload


def _run_acceptance(args: argparse.Namespace, stdin: Any = None) -> dict[str, object]:
    _require(args.execute, "execute_flag_required")
    output_dir = args.output_dir.resolve(strict=False)
    _require(not output_dir.exists(), "output_directory_already_exists")
    _require(output_dir.parent.resolve(strict=True).is_dir(), "output_parent_unavailable")
    expected_host, expected_origin = _canonical_target(
        args.target_url, args.expected_origin, args.expected_host
    )
    source = sys.stdin if stdin is None else stdin
    header = source.readline(_MAX_COOKIE_HEADER_BYTES + 2)
    cookies = _parse_cookie_header(header)
    sentinel_value = "BI-NONCREDENTIAL-" + secrets.token_urlsafe(32)
    cookies[_SENTINEL_COOKIE_NAME] = sentinel_value
    raw_header = header.rstrip("\r\n").encode("utf-8")
    subjects = _credential_subjects(raw_header, cookies)

    # Keep Windows atomic artifact temp paths below legacy MAX_PATH. The output name is restored
    # only after all bounded leak checks have completed.
    staging = output_dir.parent / f"{_STAGING_PREFIX}{secrets.token_hex(16)}"
    _require(_is_generated_staging_child(staging, output_dir), "unsafe_staging_path")
    _require(not staging.exists(), "staging_directory_already_exists")
    staging.mkdir(exist_ok=False)

    cache_dir = staging / "cache"
    temp_dir = staging / "temp"
    requested_dir = staging / "requested"
    for directory in (cache_dir, temp_dir, requested_dir):
        directory.mkdir(exist_ok=False)
    output_path = requested_dir / "report.html"
    config_path = staging / "scan-config.json"
    job_id = "fresh-auth-" + secrets.token_hex(16)
    config = _build_exact_origin_config(
        target_url=args.target_url,
        expected_origin=args.expected_origin,
        expected_host=args.expected_host,
        cache_dir=cache_dir,
        temp_dir=temp_dir,
        output_path=output_path,
        job_id=job_id,
    )
    config_path.write_text(
        json.dumps(config, indent=2, sort_keys=True, ensure_ascii=True) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    click_args = [
        "scan",
        args.target_url,
        "--config",
        str(config_path),
        "--output",
        str(output_path),
        "--format",
        "html",
        "--job-id",
        job_id,
        "--quiet",
        "--no-banner",
    ]
    for name, value in cookies.items():
        click_args.extend(("--cookie", f"{name}={value}"))

    started_at = time.perf_counter()
    (
        exit_code,
        streams,
        exception_type,
        operational_exception_type,
        operational_exception_frames,
    ) = _invoke_scan(click_args)
    scan_wall_seconds = time.perf_counter() - started_at
    staged_files = _staged_files(staging)
    stream_leak = _bytes_contain_subjects(streams, subjects)
    leaking_files = sum(_file_contains_subjects(path, subjects) for path in staged_files)
    if stream_leak or leaking_files:
        removed = _remove_verified_staging(staging, output_dir)
        return _write_failure_after_leak(
            output_dir=output_dir,
            staging_removed=removed,
            subjects=subjects,
        )

    checks: dict[str, bool] = {
        "scan_exit_zero": exit_code == 0,
        "requested_output_present": output_path.is_file() and output_path.stat().st_size > 0,
        "credential_subject_leak_scan_zero": True,
    }
    metrics: dict[str, object] = {}
    try:
        persisted_checks, metrics = _persisted_checks(
            cache_dir=cache_dir,
            job_id=job_id,
            target_url=args.target_url,
            expected_host=expected_host,
            expected_origin=expected_origin,
        )
        checks.update(persisted_checks)
    except Exception:
        checks["persisted_restart_validation"] = False

    payload: dict[str, object] = {
        "schema": "bundleinspector.fresh_authenticated_acceptance.v1",
        "passed": all(checks.values()),
        "scan": {
            "exit_code": exit_code,
            "exception_type": exception_type,
            "operational_exception_frames": operational_exception_frames,
            "operational_exception_type": operational_exception_type,
            "wall_seconds": round(scan_wall_seconds, 6),
            "diagnostics": _raw_free_scan_diagnostics(streams),
        },
        "leak_scan": {
            "stream_subject_match_count": 0,
            "file_subject_match_count": 0,
            "scanned_file_count": len(staged_files),
        },
        "scope": {
            "configured_allowed_host_count": 1,
            "include_subdomains": False,
            "third_party_policy": "skip",
            "external_traffic_claim": "persisted_dispatch_evidence_only_not_exhaustive_interception",
        },
        "metrics": metrics,
        "checks": checks,
    }
    rendered = _render_summary(payload, subjects)
    staging.rename(output_dir)
    summary_path = output_dir / "fresh-authenticated-summary.json"
    summary_path.write_text(rendered, encoding="utf-8", newline="\n")
    _require(
        not _file_contains_subjects(summary_path, subjects),
        "committed_summary_contains_subject",
    )
    return payload


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        payload = _run_acceptance(args)
    except AcceptanceSetupError as exc:
        payload = _base_payload(passed=False, error_code=exc.code)
    except Exception:
        payload = _base_payload(passed=False, error_code="unexpected_acceptance_error")
    print(json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=True, allow_nan=False))
    return 0 if payload.get("passed") is True else 1


if __name__ == "__main__":
    raise SystemExit(main())
