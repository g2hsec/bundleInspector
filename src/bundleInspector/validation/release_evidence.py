"""Local artifact identity, release evidence assembly, and fixture-only rollback.

Identity and rollback observation use only the standard library so the observer
can inspect a previous installed wheel. Receipt assembly also validates resolved
configuration with the native schema, after binding its source to the candidate.
Evidence bindings establish consistency, not independent quality approval.
"""

from __future__ import annotations

import base64
import csv
import hashlib
import importlib
import importlib.metadata
import importlib.util
import io
import json
import math
import os
import platform
import re
import stat
import subprocess
import sys
import tempfile
import zipfile
from collections.abc import Mapping
from email.parser import BytesParser
from pathlib import Path, PurePosixPath, PureWindowsPath
from typing import Any

MAX_FILE_BYTES = 512 * 1024 * 1024
MAX_JSON_BYTES = 4 * 1024 * 1024
MAX_TREE_BYTES = 256 * 1024 * 1024
MAX_FILES = 4096
REQUIRED_GATES = (
    "cohorts_c0_c10", "component_quality_privacy", "e2e_release",
    "supported_python_os", "installed_runtime_identity", "rollback_rehearsal",
)
STATUSES = {"PASS", "FAIL", "INVALID", "INSUFFICIENT", "NOT_RUN", "UNAPPROVED"}
_HEX = re.compile(r"[0-9a-f]{64}\Z")
_CODE = re.compile(r"[a-z][a-z0-9_]{0,79}\Z")


class ReleaseEvidenceError(ValueError):
    """A local release input violates the evidence contract."""


def _error(code: str) -> ReleaseEvidenceError:
    return ReleaseEvidenceError(code)


def _plain(path: Path, *, directory: bool = False) -> None:
    metadata = path.lstat()
    if stat.S_ISLNK(metadata.st_mode) or getattr(metadata, "st_file_attributes", 0) & 0x400:
        raise _error("linked_path_not_allowed")
    if not (stat.S_ISDIR(metadata.st_mode) if directory else stat.S_ISREG(metadata.st_mode)):
        raise _error("nonregular_path")


def _under(root: Path, relative: str) -> Path:
    if (
        not relative or "\\" in relative or ":" in relative
        or any(part in {"", ".", ".."} for part in relative.split("/"))
        or PurePosixPath(relative).is_absolute()
        or any(ord(char) < 32 for char in relative)
    ):
        raise _error("invalid_relative_path")
    target = root.joinpath(*relative.split("/"))
    for parent in reversed(target.parents):
        if parent == root or root in parent.parents:
            _plain(parent, directory=True)
    if not target.resolve().is_relative_to(root.resolve()):
        raise _error("path_outside_root")
    return target


def _read(path: Path, maximum: int = MAX_FILE_BYTES) -> bytes:
    _plain(path)
    before = path.stat()
    if before.st_size > maximum:
        raise _error("file_size_limit")
    with path.open("rb") as stream:
        data = stream.read(maximum + 1)
        after = os.fstat(stream.fileno())
    if len(data) > maximum or (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns) != (
        after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns
    ):
        raise _error("file_changed_or_size_limit")
    _plain(path)
    final = path.stat()
    if (final.st_dev, final.st_ino, final.st_size, final.st_mtime_ns) != (
        after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns
    ):
        raise _error("file_changed")
    return data


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def file_sha256(path: Path) -> str:
    return _sha(_read(path))


def _canonical(value: object) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def _strict_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise _error("duplicate_json_key")
        result[key] = value
    return result


def _invalid_constant(value: str) -> None:
    raise _error("nonfinite_json")


def _json_object(encoded: bytes) -> dict[str, Any]:
    try:
        value = json.loads(
            encoded, object_pairs_hook=_strict_object,
            parse_constant=_invalid_constant,
        )
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise _error("invalid_json") from exc
    if not isinstance(value, dict):
        raise _error("expected_json_object")
    return value


def read_json(path: Path) -> dict[str, Any]:
    return _json_object(_read(path, MAX_JSON_BYTES))


def write_receipt(path: Path, value: Mapping[str, Any]) -> None:
    """Create a new attempt receipt; never replace prior evidence."""
    payload = _canonical(dict(value)) + b"\n"
    if len(payload) > MAX_JSON_BYTES:
        raise _error("receipt_size_limit")
    with path.open("xb") as stream:
        stream.write(payload)
        stream.flush()
        os.fsync(stream.fileno())


def _closed(value: object, keys: set[str]) -> dict[str, Any]:
    if not isinstance(value, dict) or set(value) != keys:
        raise _error("unexpected_object_fields")
    return value


def _digest(value: object) -> str:
    if not isinstance(value, str) or not _HEX.fullmatch(value):
        raise _error("invalid_sha256")
    return value


def _code(value: object) -> str:
    if not isinstance(value, str) or not _CODE.fullmatch(value):
        raise _error("invalid_code")
    return value


def _choice(value: object, choices: set[str]) -> bool:
    return isinstance(value, str) and value in choices


def _inventory(root: Path) -> dict[str, dict[str, Any]]:
    _plain(root, directory=True)
    entries: dict[str, dict[str, Any]] = {}
    total = 0
    visited = 0
    pending = [root]
    while pending:
        directory = pending.pop()
        for path in sorted(directory.iterdir()):
            visited += 1
            if visited > MAX_FILES:
                raise _error("tree_file_limit")
            if path.is_dir():
                _plain(path, directory=True)
                pending.append(path)
                continue
            data = _read(path, MAX_TREE_BYTES)
            total += len(data)
            if total > MAX_TREE_BYTES:
                raise _error("tree_size_limit")
            entries[path.relative_to(root).as_posix()] = {"sha256": _sha(data), "size": len(data)}
    return dict(sorted(entries.items()))


def _wheel_payload(wheel: Path) -> tuple[dict[str, bytes], str, str, str]:
    encoded = _read(wheel)
    try:
        with zipfile.ZipFile(io.BytesIO(encoded)) as archive:
            infos = archive.infolist()
            if len(infos) > MAX_FILES or sum(item.file_size for item in infos) > MAX_TREE_BYTES:
                raise _error("wheel_size_limit")
            payload: dict[str, bytes] = {}
            aliases: set[str] = set()
            for item in infos:
                name = item.filename
                # Wheel files are never extracted by the observer.
                if (
                    item.is_dir() or name.startswith("/") or "\\" in name or ":" in name
                    or any(part in {"", ".", ".."} for part in name.split("/"))
                    or any(ord(char) < 32 for char in name)
                    or name.casefold() in aliases
                    or stat.S_IFMT(item.external_attr >> 16) not in {0, stat.S_IFREG}
                    or item.file_size > MAX_TREE_BYTES
                ):
                    raise _error("invalid_wheel_member")
                aliases.add(name.casefold())
                payload[name] = archive.read(item)
    except (zipfile.BadZipFile, RuntimeError) as exc:
        raise _error("invalid_wheel") from exc
    records = [name for name in payload if name.endswith(".dist-info/RECORD")]
    if len(records) != 1:
        raise _error("wheel_record_missing_or_ambiguous")
    record_name = records[0]
    record = _record(payload[record_name])
    if set(record) != set(payload):
        raise _error("wheel_record_inventory_mismatch")
    for name, data in payload.items():
        encoded_hash, size = record[name]
        if name == record_name:
            if encoded_hash or size:
                raise _error("wheel_record_self_hash")
        else:
            _record_match(data, encoded_hash, size)
    info_root = record_name.rsplit("/", 1)[0]
    metadata = BytesParser().parsebytes(payload.get(f"{info_root}/METADATA", b""))
    if metadata.get("Name", "").lower().replace("-", "").replace("_", "") != "bundleinspector":
        raise _error("wrong_distribution")
    version = metadata.get("Version")
    if not isinstance(version, str) or not re.fullmatch(r"[A-Za-z0-9.!+_-]{1,128}", version):
        raise _error("missing_distribution_version")
    return payload, info_root, version, _sha(encoded)


def _record(data: bytes) -> dict[str, tuple[str, str]]:
    try:
        rows = list(csv.reader(io.StringIO(data.decode("utf-8")), strict=True))
    except (csv.Error, UnicodeError) as exc:
        raise _error("invalid_record") from exc
    result: dict[str, tuple[str, str]] = {}
    for row in rows:
        if len(row) != 3 or row[0] in result:
            raise _error("invalid_record")
        result[row[0]] = (row[1], row[2])
    return result


def _record_match(data: bytes, encoded_hash: str, size: str) -> None:
    expected = "sha256=" + base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=").decode()
    if encoded_hash != expected or size != str(len(data)):
        raise _error("record_hash_mismatch")


def artifact_identity(wheel: Path, source_root: Path | None = None) -> dict[str, Any]:
    """Hash a wheel, verify its RECORD, and optionally bind package bytes to source."""
    payload, info_root, version, wheel_sha = _wheel_payload(wheel)
    package = {name: data for name, data in payload.items() if name.startswith("bundleInspector/")}
    if "bundleInspector/__init__.py" not in package:
        raise _error("package_missing")
    package_manifest = {name: {"sha256": _sha(data), "size": len(data)} for name, data in package.items()}
    if source_root is not None:
        for name, data in package.items():
            if _read(_under(source_root, "src/" + name)) != data:
                raise _error("source_binding_mismatch")
    return {
        "wheel_sha256": wheel_sha, "version": version,
        "record_sha256": _sha(payload[f"{info_root}/RECORD"]),
        "package_sha256": _sha(_canonical(package_manifest)),
        "package_file_count": len(package),
        "source_binding": "PASS" if source_root is not None else "NOT_RUN",
    }


def installed_runtime_identity(wheel: Path, source_root: Path | None = None) -> dict[str, Any]:
    """Verify this interpreter imports exact installed wheel bytes, never editable source."""
    if any(name == "bundleInspector" or name.startswith("bundleInspector.") for name in sys.modules):
        raise _error("package_already_imported_requires_fresh_process")
    identity = artifact_identity(wheel, source_root)
    payload, info_root, version, wheel_sha = _wheel_payload(wheel)
    if identity["wheel_sha256"] != wheel_sha:
        raise _error("wheel_changed_during_observation")
    distribution = importlib.metadata.distribution("bundleInspector")
    if distribution.version != version:
        raise _error("installed_version_mismatch")
    installed_root = Path(str(distribution.locate_file(""))).resolve()
    if not installed_root.is_relative_to(Path(sys.prefix).resolve()):
        raise _error("distribution_outside_runtime_prefix")
    direct_url = distribution.read_text("direct_url.json")
    if direct_url:
        provenance = json.loads(direct_url)
        if provenance.get("dir_info", {}).get("editable"):
            raise _error("editable_install_not_allowed")
        hashes = provenance.get("archive_info", {}).get("hashes", {})
        if hashes.get("sha256") != identity["wheel_sha256"]:
            raise _error("installed_artifact_provenance_mismatch")
    installed_record = _record(_read(_under(installed_root, f"{info_root}/RECORD")))
    expected_package = {
        name.removeprefix("bundleInspector/"): {"sha256": _sha(data), "size": len(data)}
        for name, data in payload.items()
        if name.startswith("bundleInspector/")
    }

    def package_inventory() -> None:
        actual = _inventory(installed_root / "bundleInspector")
        if any(name.endswith((".pyc", ".pyo")) for name in actual):
            raise _error("installed_bytecode_not_admitted_use_no_compile_and_B")
        if set(actual) != set(expected_package):
            raise _error("installed_package_inventory_mismatch")
        if actual != expected_package:
            raise _error("installed_package_payload_mismatch")

    package_inventory()
    for name, expected in payload.items():
        if name == f"{info_root}/RECORD":
            continue
        actual = _read(_under(installed_root, name))
        if actual != expected or name not in installed_record:
            raise _error("installed_payload_mismatch")
        _record_match(actual, *installed_record[name])
    module = importlib.import_module("bundleInspector")
    origin = getattr(module, "__file__", None)
    if origin is None or Path(origin).resolve() != installed_root / "bundleInspector/__init__.py":
        raise _error("import_origin_mismatch")
    package_inventory()
    return {
        "schema": "InstalledReleaseIdentity/v1", "status": "PASS", **identity,
        "python_version": platform.python_version(), "implementation": platform.python_implementation(),
        "platform": sys.platform, "executable_sha256": file_sha256(Path(sys.executable).resolve(strict=True)),
        "installed_record_sha256": file_sha256(installed_root / info_root / "RECORD"),
        "import_origin": "installed_wheel", "observer_sha256": file_sha256(Path(__file__)),
    }


_ARTIFACT_FIELDS = {
    "wheel_sha256", "version", "record_sha256", "package_sha256",
    "package_file_count", "source_binding",
}
_IDENTITY_FIELDS = _ARTIFACT_FIELDS | {
    "schema", "status", "python_version", "implementation", "platform", "executable_sha256",
    "installed_record_sha256", "import_origin", "observer_sha256",
}
_STEPS = (
    "prior_venv", "prior_install", "prior_identity", "candidate_venv", "candidate_install",
    "candidate_identity", "prior_seed", "prior_read", "candidate_extend", "candidate_read", "prior_after",
)
_PHASES = _STEPS[6:]


def _artifact_receipt(value: object) -> dict[str, Any]:
    artifact = _closed(value, _ARTIFACT_FIELDS)
    for key in ("wheel_sha256", "record_sha256", "package_sha256"):
        _digest(artifact[key])
    if (type(artifact["package_file_count"]) is not int
            or not 1 <= artifact["package_file_count"] <= MAX_FILES
            or not _choice(artifact["source_binding"], {"PASS", "NOT_RUN"})
            or not isinstance(artifact["version"], str)
            or not re.fullmatch(r"[A-Za-z0-9.!+_-]{1,128}", artifact["version"])):
        raise _error("invalid_artifact_receipt")
    return artifact


def _identity_receipt(value: object) -> dict[str, Any]:
    identity = _closed(value, _IDENTITY_FIELDS)
    _artifact_receipt({key: identity[key] for key in _ARTIFACT_FIELDS})
    for key in ("executable_sha256", "installed_record_sha256", "observer_sha256"):
        _digest(identity[key])
    if (identity["schema"] != "InstalledReleaseIdentity/v1" or identity["status"] != "PASS"
            or identity["import_origin"] != "installed_wheel"
            or not isinstance(identity["python_version"], str)
            or not re.fullmatch(r"[0-9]{1,2}\.[0-9]{1,2}\.[0-9]{1,3}", identity["python_version"])
            or not _choice(identity["implementation"], {"CPython", "PyPy", "Jython", "IronPython"})):
        raise _error("invalid_identity_receipt")
    _code(identity["platform"])
    return identity


def _rollback_receipt(value: object) -> dict[str, Any]:
    required = {
        "schema", "status", "attempt_id", "candidate", "prior", "probe_sha256", "observer_sha256",
        "steps", "cache_snapshots", "preserved_cache_snapshots", "old_reports_readable", "new_data_preserved",
        "new_reports_readable_by_prior", "reason_codes", "scope", "os_sandbox",
    }
    if not isinstance(value, dict):
        raise _error("invalid_rollback_receipt")
    runtime_fields = set(value) & {"candidate_runtime", "prior_runtime"}
    rollback = _closed(value, required | runtime_fields)
    if (rollback["schema"] != "RollbackRehearsal/v1" or not _choice(rollback["status"], {"PASS", "FAIL"})
            or rollback["scope"] != "synthetic_fixture_only" or rollback["os_sandbox"] is not False
            or rollback["new_reports_readable_by_prior"] != "NOT_RUN"
            or not isinstance(rollback["attempt_id"], str)
            or not re.fullmatch(r"rollback-[a-z0-9_]{8,32}", rollback["attempt_id"])):
        raise _error("invalid_rollback_receipt")
    for role in ("candidate", "prior"):
        artifact = _artifact_receipt(rollback[role])
        if f"{role}_runtime" in runtime_fields:
            runtime = _identity_receipt(rollback[f"{role}_runtime"])
            if any(runtime[key] != artifact[key] for key in _ARTIFACT_FIELDS):
                raise _error("rollback_runtime_binding_mismatch")
    if rollback["candidate"]["wheel_sha256"] == rollback["prior"]["wheel_sha256"]:
        raise _error("distinct_prior_artifact_required")
    for key in ("probe_sha256", "observer_sha256"):
        _digest(rollback[key])
    for key in ("old_reports_readable", "new_data_preserved"):
        if type(rollback[key]) is not bool:
            raise _error("invalid_rollback_receipt")
    reasons = rollback["reason_codes"]
    if not isinstance(reasons, list) or len(reasons) > 16:
        raise _error("invalid_rollback_reasons")
    for reason in reasons:
        _code(reason)
    steps = rollback["steps"]
    if not isinstance(steps, list) or len(steps) > len(_STEPS):
        raise _error("invalid_rollback_steps")
    for index, step in enumerate(steps):
        keys = {"step", "status", "reason"} if isinstance(step, dict) and "reason" in step else {
            "step", "status", "exit_code",
        }
        step = _closed(step, keys)
        if step["step"] != _STEPS[index] or not _choice(step["status"], {"PASS", "FAIL"}):
            raise _error("invalid_rollback_steps")
        if "reason" in step:
            if step["status"] != "FAIL" or not _choice(step["reason"], {"process_timeout", "process_start_failed"}):
                raise _error("invalid_rollback_steps")
        elif type(step["exit_code"]) is not int or ((step["exit_code"] == 0) != (step["status"] == "PASS")):
            raise _error("invalid_rollback_steps")
    for key, allowed in (("cache_snapshots", set(_PHASES)), ("preserved_cache_snapshots", {"baseline", "candidate"})):
        snapshots = rollback[key]
        if not isinstance(snapshots, dict) or not set(snapshots) <= allowed:
            raise _error("invalid_cache_snapshots")
        for snapshot in snapshots.values():
            _closed(snapshot, {"sha256", "files", "bytes"})
            _digest(snapshot["sha256"])
            if (type(snapshot["files"]) is not int or not 0 <= snapshot["files"] <= MAX_FILES
                    or type(snapshot["bytes"]) is not int or not 0 <= snapshot["bytes"] <= MAX_TREE_BYTES):
                raise _error("invalid_cache_snapshots")
    if rollback["status"] == "PASS":
        snapshots = rollback["cache_snapshots"]
        preserved = rollback["preserved_cache_snapshots"]
        if (reasons or not rollback["old_reports_readable"] or not rollback["new_data_preserved"]
                or len(runtime_fields) != 2 or len(steps) != len(_STEPS)
                or any(step["status"] != "PASS" for step in steps)
                or set(snapshots) != set(_PHASES) or set(preserved) != {"baseline", "candidate"}
                or snapshots["prior_seed"] != snapshots["prior_read"]
                or snapshots["candidate_extend"] != snapshots["candidate_read"]
                or snapshots["candidate_read"] != snapshots["prior_after"]
                or snapshots["prior_seed"] != preserved["baseline"]
                or snapshots["candidate_extend"] != preserved["candidate"]
                or snapshots["candidate_extend"]["files"] <= snapshots["prior_seed"]["files"]):
            raise _error("rollback_pass_invariants_missing")
    return rollback


# The v2 plan admits the complete Config.to_dict() shape used by the native v1
# performance receipt. Keep this structural contract local: the observer must
# run with the standard library, including outside an installed candidate.
# Values and defaults are never filled in by this observer. Their exact canonical
# bytes must agree with the native runtime's config_fingerprint instead.
_RESOLVED_SECTIONS = {
    "scope": "allowed_domains allowed_paths cdn_patterns denied_domains denied_paths include_subdomains third_party_policy",
    "auth": "basic_auth bearer_token cookies headers",
    "crawler": "block_state_changing_requests cleanup_timeout_s explore_routes follow_redirects headless_wait_time interactive_clicking max_concurrent max_depth max_file_size max_js_files max_pages max_redirects max_retries max_route_exploration navigation_attempt_timeout page_timeout rate_limit request_timeout retry_delay use_headless user_agent",
    "parser": "analysis_worker_timeout beautify beautify_max_bytes build_call_graph extract_calls extract_imports extract_strings partial_on_error resolve_sourcemaps tolerant",
    "rules": "client_side_gating_enabled client_side_gating_severity custom_rules_file dormant_endpoint_detection_enabled enabled_categories entropy_threshold extract_headers extract_parameters mask_secrets min_confidence runtime_endpoint_surfacing_enabled secret_visible_chars",
    "output": "format include_ast include_raw_content include_snippets locale min_risk_tier min_severity output_dir output_file snippet_context_lines",
    "performance": "admission_profile cancel_grace_s checkpoint_interval_s commit_timeout_s controller_reserve_mib execution infrastructure_retries input_memory_multiplier ipc_message_kib ir_cache_enabled job_memory_mib parse_cache_enabled parse_cache_entry_mib parse_cache_max_entries parse_cache_quota_mib queue_body_mib report_package_enabled report_package_quota_mib result_timeout_s serialized_payload_max_mib spill_max_mib static_cache_enabled worker_cgroup_parent worker_memory_limit_mib worker_reserve_mib worker_start_timeout_s workers",
}
# Keys that Config.to_dict() serializes only when they differ from their defaults (config.py
# `_omit_default_valued_fields`): a resolved section may carry them, never requires them. A
# supplied default is still rejected by `_validate_resolved_configuration`, because the native
# canonical dump omits it.
_OPTIONAL_RESOLVED_KEYS = {
    "auth": frozenset({"per_origin", "share_across_targets"}),
    "rules": frozenset({"base64_rescan"}),
    "crawler": frozenset({
        "probe_chunk_directories", "route_param_placeholder", "excluded_page_hosts",
        "first_party_unbounded",
    }),
    "parser": frozenset({
        "probe_sourcemaps", "analysis_worker_timeout_per_mib", "local_base_url",
        "first_party_analysis_timeout_ceiling",
    }),
}
# Whole sections that Config.to_dict() omits while every value is its default.
_OPTIONAL_RESOLVED_SECTIONS = frozenset({"server_info"})
_FEATURE_FLAGS = {
    "parse_cache": "parse_cache_enabled", "ir_cache": "ir_cache_enabled",
    "static_cache": "static_cache_enabled", "report_package": "report_package_enabled",
}
_CACHE_PRODUCERS = {
    "parse_cache": "protected_parse_cache.cache",
    "ir_cache": "protected_ir_cache.cache",
    "static_cache": "protected_static_cache.cache",
}
_TERMINAL_AXES = {"collection", "analysis", "publication", "output"}
_NATIVE_CONFIG_MODULES = (
    "config.py", "core/source_limits.py", "storage/identifiers.py", "utils/yaml_loader.py",
)
_CONFIG_PATH_FIELDS = (
    (None, "cache_dir"), (None, "temp_dir"), ("rules", "custom_rules_file"),
    ("output", "output_file"), ("output", "output_dir"),
)
# The native RunPerformanceReceipt/v1 engine algorithm in core.resume_policy.
# Keep identity/rollback independent of importing the candidate package.
_ENGINE_FINGERPRINT_PATHS = (
    "parser", "rules", "correlator", "classifier", "collector", "normalizer",
    "core", "storage/models.py", "cli.py",
)


def _candidate_engine_revision(payload: dict[str, bytes]) -> str:
    """Apply the native relative-path/NUL/source/NUL hash to verified wheel bytes."""
    digest = hashlib.sha256()
    for name in sorted(payload):
        if not name.startswith("bundleInspector/"):
            continue
        relative = name.removeprefix("bundleInspector/")
        if relative in _ENGINE_FINGERPRINT_PATHS or any(
            relative.startswith(prefix + "/") and relative.endswith(".py")
            for prefix in _ENGINE_FINGERPRINT_PATHS
        ):
            digest.update(relative.encode("utf-8") + b"\0" + payload[name] + b"\0")
    return digest.hexdigest()


def _candidate_config_model(payload: dict[str, bytes]) -> Any:
    """Use the local native schema only when its actual module origins match the wheel.

    Candidate files are data, never imported or executed. Resolve all native module
    origins before importing Config, and recheck loaded origins/bytes afterward.
    """
    def bound_origin(name: str, expected: bytes) -> Path:
        module = sys.modules.get(name)
        spec = getattr(module, "__spec__", None) if module is not None else importlib.util.find_spec(name)
        if spec is None or not isinstance(spec.origin, str):
            raise _error("candidate_configuration_schema_mismatch")
        origin = Path(spec.origin)
        if module is not None:
            loaded_origin = getattr(module, "__file__", None)
            if not isinstance(loaded_origin, str) or Path(loaded_origin).resolve() != origin.resolve():
                raise _error("candidate_configuration_schema_mismatch")
        if _read(origin, MAX_JSON_BYTES) != expected:
            raise _error("candidate_configuration_schema_mismatch")
        return origin.resolve()

    try:
        bindings = {}
        for relative in _NATIVE_CONFIG_MODULES:
            expected = payload.get("bundleInspector/" + relative)
            if expected is None:
                raise _error("candidate_configuration_schema_mismatch")
            name = "bundleInspector." + relative.removesuffix(".py").replace("/", ".")
            bindings[name] = (bound_origin(name, expected), expected)
        module = importlib.import_module("bundleInspector.config")
        for name, (origin, expected) in bindings.items():
            if name not in sys.modules or bound_origin(name, expected) != origin:
                raise _error("candidate_configuration_schema_mismatch")
        return module.Config
    except (ImportError, OSError, ValueError, AttributeError, TypeError):
        raise _error("candidate_configuration_schema_mismatch") from None


def _validate_resolved_configuration(config: dict[str, Any], model: Any) -> None:
    """Reject invalid/coerced/default-filled snapshots without reading configured paths."""
    try:
        normalized = model.model_validate(config).model_dump(mode="json")
        # A Path's JSON separator spelling depends on the producing OS. Preserve
        # those five validated strings instead of rewriting them on this host.
        for section, field in _CONFIG_PATH_FIELDS:
            supplied = config[section] if section else config
            target = normalized[section] if section else normalized
            value = supplied[field]
            if value is not None:
                if type(value) is not str or value not in {
                    str(PurePosixPath(value)), str(PureWindowsPath(value)),
                }:
                    raise ValueError("invalid_serialized_path")
                target[field] = value
        if _canonical(normalized) != _canonical(config):
            raise ValueError("configuration_not_resolved")
    except (ValueError, TypeError, OverflowError):
        # Native validators can quote credentials or private configuration values.
        raise _error("invalid_resolved_configuration") from None


def _resolved_section_keys_admitted(section: str, required: set[str], present: set[str]) -> bool:
    """Every required key is present and nothing outside required + optional keys is."""
    return required <= present <= required | _OPTIONAL_RESOLVED_KEYS.get(section, frozenset())


def _configured_features(config: dict[str, Any]) -> list[str]:
    root_keys = set(_RESOLVED_SECTIONS) | {
        "log_level", "verbose", "quiet", "cache_dir", "temp_dir", "job_id", "resume",
    }
    if not root_keys <= set(config) <= root_keys | _OPTIONAL_RESOLVED_SECTIONS or any(
        not isinstance(config[name], dict)
        or not _resolved_section_keys_admitted(name, set(keys.split()), set(config[name]))
        for name, keys in _RESOLVED_SECTIONS.items()
    ):
        raise _error("resolved_configuration_incomplete")
    performance = config["performance"]
    if not _choice(performance["execution"], {"legacy", "isolated"}) or any(
        type(performance[field]) is not bool for field in _FEATURE_FLAGS.values()
    ):
        raise _error("invalid_resolved_configuration")
    result = [name for name, field in _FEATURE_FLAGS.items() if performance[field]]
    if performance["execution"] == "isolated":
        result.append("isolated_executor")
    for feature, field in (
        ("worker_memory_limit", "worker_memory_limit_mib"),
        ("checkpoint_interval", "checkpoint_interval_s"),
    ):
        value = performance[field]
        if value is not None and not (field == "worker_memory_limit_mib" and value == "auto"):
            if type(value) not in {int, float} or not 0 < value <= 1048576:
                raise _error("invalid_resolved_configuration")
            result.append(feature)
    if performance["admission_profile"] is not None:
        if not isinstance(performance["admission_profile"], dict):
            raise _error("invalid_resolved_configuration")
        result.append("admission_profile")
    return sorted(result)


def _feature_claim(value: object, expected: list[str], *, kind: str) -> None:
    if (not isinstance(value, list) or len(value) > 64
            or any(not isinstance(item, str) for item in value)
            or len(set(value)) != len(value) or sorted(value) != expected):
        raise _error(f"{kind}_features_mismatch")


def _runtime_configuration(
    runtime: dict[str, Any], config_sha: str, configured: list[str], engine_revision: str,
) -> dict[str, dict[str, str]]:
    metadata = runtime.get("metadata")
    if (runtime.get("schema") != "RunPerformanceReceipt/v1" or not isinstance(metadata, dict)
            or type(metadata.get("schema_revision")) is not int or metadata["schema_revision"] != 1
            or type(runtime.get("valid")) is not bool):
        raise _error("invalid_runtime_receipt")
    if _digest(metadata.get("config_fingerprint")) != config_sha:
        raise _error("runtime_configuration_binding_mismatch")
    if metadata.get("engine_revision") != engine_revision:
        raise _error("runtime_engine_binding_mismatch")
    for key in ("invalid_reasons", "incomplete_codes"):
        codes = runtime.get(key)
        if not isinstance(codes, list) or len(codes) > 128:
            raise _error("invalid_runtime_receipt")
        for code in codes:
            _code(code)
    terminals = runtime.get("terminal")
    complete = (
        runtime["valid"] and not runtime["invalid_reasons"] and not runtime["incomplete_codes"]
        and isinstance(terminals, dict) and set(terminals) == _TERMINAL_AXES
        and all(value == "completed" for value in terminals.values())
    )
    all_features = set(_FEATURE_FLAGS) | {
        "isolated_executor", "worker_memory_limit", "checkpoint_interval", "admission_profile",
    }
    observations = {
        name: {"status": "UNKNOWN" if name in configured else "DISABLED",
               "basis": "runtime_incomplete" if name in configured else "resolved_configuration"}
        for name in sorted(all_features)
    }
    if not complete:
        return observations
    for name in configured:
        observations[name]["basis"] = "native_activation_unobserved"
    resources = runtime.get("resources")
    executor = runtime.get("executor_observations")
    workers = resources.get("max_workers") if isinstance(resources, dict) else None
    isolated = (
        type(workers) is int and workers > 0
        and isinstance(executor, dict) and executor.get("scope") == "isolated_slots"
    )
    if isolated and "isolated_executor" not in configured:
        raise _error("runtime_feature_configuration_mismatch")
    if isolated:
        observations["isolated_executor"] = {"status": "ACTIVE", "basis": "isolated_worker_observation"}
    rows = runtime.get("counter_observations")
    if not isinstance(rows, list) or len(rows) > 128:
        return observations
    for feature, scope in _CACHE_PRODUCERS.items():
        matches = [row for row in rows if isinstance(row, dict) and row.get("scope") == scope]
        if len(matches) != 1 or matches[0].get("family") != "cache":
            continue
        values = matches[0].get("values")
        # Bypasses, totals, scope labels and zero initializations do not establish
        # that a protected cache actually serviced a lookup or reuse.
        if (isinstance(values, dict) and {"hits", "misses", "reuses"} <= set(values)
                and all(type(value) is int and value >= 0 for value in values.values())
                and sum(values[name] for name in ("hits", "misses", "reuses")) > 0):
            if feature not in configured:
                raise _error("runtime_feature_configuration_mismatch")
            if isolated:
                observations[feature] = {"status": "ACTIVE", "basis": scope}
    return observations


def assemble_release_receipt(
    *, wheel: Path, source_root: Path, plan_path: Path, identity_path: Path | None = None,
    rollback_path: Path | None = None,
) -> dict[str, Any]:
    """Bind declared gates and metrics without inventing unrun gates or authorizing defaults.

    ReleasePlan/v2 binds configurations [{id, resolved_config, runtime_receipt,
    semantic_config_sha256, configured_features, activated_features}]. Both file
    references use {path, sha256}, relative to the plan. resolved_config is the
    exact, complete Config.to_dict() snapshot used by that runtime, including
    defaults and overrides; sparse input files and redacted report config are
    not substitutes. No defaults are resolved here and no config values escape.
    Native schema sources must match the candidate wheel. Their full JSON round
    trip must be exact except for validated Path strings from another platform.
    Runtime engine_revision must match the native hash of candidate engine bytes;
    package_fingerprint describes installed distributions and is not this hash.

    Gates use {gate, status, evidence: [{path, sha256, configuration_id}]}.
    Metrics use {metric, value, unit, evidence_sha256, configuration_id}.
    configuration_id is required and may be null for explicitly independent
    evidence. Procedures use {path, sha256}. Config binding and observed-active
    features remain supplied observations, not provenance or release approval.
    """
    artifact = artifact_identity(wheel, source_root)
    plan_bytes = _read(plan_path, MAX_JSON_BYTES)
    plan = _json_object(plan_bytes)
    if plan.get("schema") != "ReleasePlan/v2":
        raise _error("invalid_release_plan_schema")
    plan = _closed(plan, {
        "schema", "candidate_sha256", "package_sha256", "configurations",
        "gates", "performance_metrics", "migration_procedure",
        "rollback_procedure",
    })
    if (_digest(plan["candidate_sha256"]) != artifact["wheel_sha256"]
            or _digest(plan["package_sha256"]) != artifact["package_sha256"]):
        raise _error("plan_artifact_binding_mismatch")
    payload, _, _, observed_wheel_sha = _wheel_payload(wheel)
    if observed_wheel_sha != artifact["wheel_sha256"]:
        raise _error("wheel_changed_during_observation")
    engine_revision = _candidate_engine_revision(payload)
    config_model = _candidate_config_model(payload)
    def evidence_bytes(ref: object, *, maximum: int = MAX_FILE_BYTES) -> tuple[str, bytes]:
        entry = _closed(ref, {"path", "sha256"})
        expected = _digest(entry["sha256"])
        if not isinstance(entry["path"], str):
            raise _error("invalid_evidence_path")
        encoded = _read(_under(plan_path.parent, entry["path"]), maximum)
        if _sha(encoded) != expected:
            raise _error("evidence_hash_mismatch")
        return expected, encoded

    def evidence(ref: object) -> str:
        return evidence_bytes(ref)[0]

    entries = plan["configurations"]
    if not isinstance(entries, list) or not 1 <= len(entries) <= 64:
        raise _error("invalid_configurations")
    configurations = []
    configuration_ids: set[str] = set()
    runtime_hashes: set[str] = set()
    for item in entries:
        entry = _closed(item, {
            "id", "resolved_config", "runtime_receipt", "semantic_config_sha256",
            "configured_features", "activated_features",
        })
        name = _code(entry["id"])
        if name in configuration_ids:
            raise _error("duplicate_configuration_id")
        configuration_ids.add(name)
        resolved_sha, resolved_bytes = evidence_bytes(entry["resolved_config"], maximum=MAX_JSON_BYTES)
        config = _json_object(resolved_bytes)
        configured = _configured_features(config)
        _validate_resolved_configuration(config, config_model)
        config_sha = _sha(_canonical(config))
        if _digest(entry["semantic_config_sha256"]) != config_sha:
            raise _error("configuration_digest_mismatch")
        _feature_claim(entry["configured_features"], configured, kind="configured")
        runtime_sha, runtime_bytes = evidence_bytes(entry["runtime_receipt"], maximum=MAX_JSON_BYTES)
        if runtime_sha in runtime_hashes:
            raise _error("duplicate_runtime_receipt")
        runtime_hashes.add(runtime_sha)
        runtime = _json_object(runtime_bytes)
        observations = _runtime_configuration(runtime, config_sha, configured, engine_revision)
        active = sorted(name for name, row in observations.items() if row["status"] == "ACTIVE")
        _feature_claim(entry["activated_features"], active, kind="activated")
        configurations.append({
            "id": name, "resolved_config_sha256": resolved_sha,
            "runtime_receipt_sha256": runtime_sha, "semantic_config_sha256": config_sha,
            "engine_revision": engine_revision,
            "configured_features": configured, "activated_features": active,
            "feature_observations": observations, "runtime_valid": runtime["valid"],
            "binding_status": "PASS", "assessment_scope": "supplied_runtime_configuration_consistency",
        })

    def configuration_id(value: object) -> str | None:
        if value is not None and (not isinstance(value, str) or value not in configuration_ids):
            raise _error("unknown_configuration_id")
        return value

    gates: dict[str, dict[str, Any]] = {
        gate: {"status": "NOT_RUN", "basis": "missing_evidence", "evidence_sha256": [], "evidence_bindings": []}
        for gate in REQUIRED_GATES
    }
    declarations = plan["gates"]
    if not isinstance(declarations, list) or len(declarations) > len(REQUIRED_GATES):
        raise _error("invalid_gates")
    declared: set[str] = set()
    for item in declarations:
        gate = _closed(item, {"gate", "status", "evidence"})
        name = gate["gate"]
        status = gate["status"]
        if name not in REQUIRED_GATES or name in declared or not _choice(status, STATUSES):
            raise _error("invalid_gate_declaration")
        declared.add(name)
        refs = gate["evidence"]
        if not isinstance(refs, list) or len(refs) > 64 or (status == "PASS" and not refs):
            raise _error("gate_evidence_required")
        bindings = []
        for ref in refs:
            ref = _closed(ref, {"path", "sha256", "configuration_id"})
            config_id = configuration_id(ref["configuration_id"])
            hashed = evidence({"path": ref["path"], "sha256": ref["sha256"]})
            bindings.append({"sha256": hashed, "configuration_id": config_id})
        gates[name] = {
            "status": "UNAPPROVED" if status == "PASS" else status,
            "declared_status": status, "basis": "external_declaration_requires_review",
            "evidence_sha256": [item["sha256"] for item in bindings], "evidence_bindings": bindings,
        }
    if identity_path is not None:
        identity_bytes = _read(identity_path, MAX_JSON_BYTES)
        identity = _identity_receipt(_json_object(identity_bytes))
        identity_sha = _sha(identity_bytes)
        if any(identity[key] != artifact[key] for key in _ARTIFACT_FIELDS):
            raise _error("identity_receipt_binding_mismatch")
        gates["installed_runtime_identity"] = {
            "status": "UNAPPROVED", "declared_status": "PASS",
            "basis": "supplied_observation_requires_review",
            "evidence_sha256": [identity_sha],
            "evidence_bindings": [{"sha256": identity_sha, "configuration_id": None}],
            "python_version": identity["python_version"], "platform": identity["platform"],
        }
    if rollback_path is not None:
        rollback_bytes = _read(rollback_path, MAX_JSON_BYTES)
        rollback = _rollback_receipt(_json_object(rollback_bytes))
        rollback_sha = _sha(rollback_bytes)
        # Native rollback identifies its wheel without a source root (NOT_RUN).
        # Assembly verifies source separately; every wheel-derived fact must match.
        if any(rollback["candidate"][key] != artifact[key] for key in _ARTIFACT_FIELDS - {"source_binding"}):
            raise _error("rollback_receipt_binding_mismatch")
        status = rollback.get("status")
        if status not in {"PASS", "FAIL", "NOT_RUN"}:
            raise _error("invalid_rollback_status")
        gates["rollback_rehearsal"] = {
            "status": "UNAPPROVED" if status == "PASS" else status,
            "declared_status": status, "basis": "supplied_fixture_observation_requires_review",
            "evidence_sha256": [rollback_sha],
            "evidence_bindings": [{"sha256": rollback_sha, "configuration_id": None}],
        }
    # Supplied observations can replace declared gates. Bind metrics only to
    # evidence retained in the final gates, including those new observations.
    evidence_bindings = {
        (ref["sha256"], ref["configuration_id"])
        for gate in gates.values() for ref in gate["evidence_bindings"]
    }
    metrics = plan["performance_metrics"]
    if not isinstance(metrics, list) or len(metrics) > 128:
        raise _error("invalid_metrics")
    metric_names: set[tuple[str, str | None]] = set()
    for item in metrics:
        metric = _closed(item, {"metric", "value", "unit", "evidence_sha256", "configuration_id"})
        config_id = configuration_id(metric["configuration_id"])
        name = _code(metric["metric"])
        _code(metric["unit"])
        if ((name, config_id) in metric_names or type(metric["value"]) not in {int, float}
                or abs(metric["value"]) > 1e308 or not math.isfinite(metric["value"])
                or (_digest(metric["evidence_sha256"]), config_id) not in evidence_bindings):
            raise _error("invalid_metric_binding")
        metric_names.add((name, config_id))
    procedures = {}
    for key in ("migration_procedure", "rollback_procedure"):
        procedures[key] = None if plan[key] is None else evidence(plan[key])
    unmet = [f"{name}:{item['status']}" for name, item in gates.items() if item["status"] != "PASS"]
    unmet.extend(f"{key}:NOT_RUN" for key, value in procedures.items() if value is None)
    unmet.append("default_transition:UNAPPROVED")
    return {
        "schema": "ReleaseReceipt/v2", "status": "UNAPPROVED", "artifact": artifact,
        "plan_sha256": _sha(plan_bytes), "configurations": configurations,
        "gates": gates, "performance_metrics": metrics,
        "procedure_sha256": procedures, "unmet_criteria": unmet,
        "default_transition": "UNAPPROVED", "quality_approval": "UNAPPROVED",
        "assessment_scope": "local_bindings_and_declared_evidence",
    }


_PROBE_BOOTSTRAP = """
import ipaddress, runpy, sys
def guard(event, args):
    if event in {'subprocess.Popen', 'os.system', 'os.posix_spawn'}:
        raise RuntimeError('rollback_probe_external_io_denied')
    if event in {'socket.connect', 'socket.bind', 'socket.sendto', 'socket.getaddrinfo'}:
        address = args[0] if event == 'socket.getaddrinfo' else args[-1]
        host = address[0] if isinstance(address, tuple) else address
        try:
            local = ipaddress.ip_address(host).is_loopback
        except ValueError:
            local = False
        if not local:
            raise RuntimeError('rollback_probe_external_io_denied')
sys.addaudithook(guard)
script, phase, cache, result = sys.argv[1:]
sys.argv = [script, '--phase', phase, '--cache', cache, '--output', result]
runpy.run_path(script, run_name='__main__')
"""


_OFFLINE_PIP_BOOTSTRAP = """
import runpy, sys
def guard(event, args):
    if event in {'socket.connect', 'socket.bind', 'socket.sendto', 'socket.getaddrinfo',
                 'subprocess.Popen', 'os.system', 'os.posix_spawn'}:
        raise RuntimeError('offline_install_external_io_denied')
sys.addaudithook(guard)
sys.argv = ['pip', *sys.argv[1:]]
runpy.run_module('pip', run_name='__main__')
"""


_NATIVE_STORAGE_PROBE = '''"""Synthetic native report reader/writer for rollback rehearsals."""
import argparse
import asyncio
import hashlib
import json
from pathlib import Path

from bundleInspector.storage.finding_store import FindingStore
from bundleInspector.storage.models import Evidence, Finding, Report

parser = argparse.ArgumentParser()
parser.add_argument('--phase', required=True)
parser.add_argument('--cache', type=Path, required=True)
parser.add_argument('--output', type=Path, required=True)
args = parser.parse_args()

def report(label):
    url = 'https://example.invalid/' + label + '.js'
    return Report(
        id=label + '_report', job_id=label + '_job', seed_urls=[url],
        findings=[Finding(
            id=label + '_finding', rule_id='rollback_fixture', category='endpoint',
            severity='info', confidence='high', title='Synthetic rollback fixture',
            evidence=Evidence(file_url=url, file_hash='a' * 64, line=7),
            extracted_value='/fixture/' + label, value_type='url',
        )],
    )

def projection(value):
    return {
        'id': value.id, 'job_id': value.job_id, 'seed_urls': value.seed_urls,
        'findings': [{
            'id': item.id, 'rule_id': item.rule_id, 'category': item.category.value,
            'severity': item.severity.value, 'confidence': item.confidence.value,
            'title': item.title, 'extracted_value': item.extracted_value,
            'value_type': item.value_type, 'file_url': item.evidence.file_url,
            'file_hash': item.evidence.file_hash, 'line': item.evidence.line,
        } for item in value.findings],
    }

async def read(label):
    value = await FindingStore(args.cache / (label + '_job')).get_report(label + '_report')
    if value is None or projection(value) != projection(report(label)):
        raise RuntimeError('native_fixture_semantic_mismatch')
    encoded = json.dumps(projection(value), sort_keys=True, separators=(',', ':')).encode()
    return hashlib.sha256(encoded).hexdigest()

async def main():
    if args.phase == 'prior_seed':
        await FindingStore(args.cache / 'old_job').store_report(report('old'))
    elif args.phase == 'candidate_extend':
        await FindingStore(args.cache / 'new_job').store_report(report('new'))
    elif args.phase not in {'prior_read', 'candidate_read', 'prior_after'}:
        raise RuntimeError('unknown_probe_phase')
    existing = {'old_report': await read('old')}
    new = {}
    if args.phase in {'candidate_extend', 'candidate_read'}:
        new = {'new_report': await read('new')}
    with args.output.open('x', encoding='utf-8') as stream:
        json.dump({'schema': 'RollbackProbe/v1', 'phase': args.phase,
                   'existing_reports': existing, 'new_reports': new}, stream, sort_keys=True)

asyncio.run(main())
'''


def write_native_storage_probe(path: Path) -> str:
    """Export the reviewed synthetic native storage probe, returning its exact SHA256."""
    encoded = _NATIVE_STORAGE_PROBE.encode("utf-8")
    with path.open("xb") as stream:
        stream.write(encoded)
    return _sha(encoded)


def _execute(command: list[str], cwd: Path, env: dict[str, str], timeout: int) -> dict[str, Any]:
    try:
        completed = subprocess.run(
            command, cwd=cwd, env=env, stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=timeout, check=False,
        )
    except subprocess.TimeoutExpired:
        return {"status": "FAIL", "reason": "process_timeout"}
    except OSError:
        return {"status": "FAIL", "reason": "process_start_failed"}
    return {
        "status": "PASS" if completed.returncode == 0 else "FAIL",
        "exit_code": completed.returncode,
    }


def _probe_result(path: Path, phase: str) -> dict[str, Any]:
    value = _closed(read_json(path), {"schema", "phase", "existing_reports", "new_reports"})
    if value["schema"] != "RollbackProbe/v1" or value["phase"] != phase:
        raise _error("probe_protocol_mismatch")
    for key in ("existing_reports", "new_reports"):
        reports = value[key]
        if not isinstance(reports, dict) or len(reports) > 128:
            raise _error("invalid_probe_reports")
        for name, digest in reports.items():
            _code(name)
            _digest(digest)
    if not value["existing_reports"]:
        raise _error("existing_report_read_required")
    return value


def rehearse_rollback(
    *, candidate_wheel: Path, prior_wheel: Path, candidate_sha256: str, prior_sha256: str,
    probe_script: Path, probe_sha256: str, workspace: Path,
    wheelhouse: Path | None = None, timeout: int = 60,
) -> dict[str, Any]:
    """Install explicit artifacts offline and rehearse only on a newly seeded fixture.

    The trusted, hash-bound probe implements prior_seed, prior_read,
    candidate_extend, candidate_read, prior_after. It receives --cache inside
    the attempt and must produce RollbackProbe/v1 with semantic report digests.
    No existing cache is accepted, copied, migrated or deleted. Attempts and
    all candidate-created data remain on disk, including failures.
    """
    if type(timeout) is not int or not 1 <= timeout <= 60:
        raise _error("invalid_process_timeout")
    _plain(workspace, directory=True)
    candidate = artifact_identity(candidate_wheel)
    prior = artifact_identity(prior_wheel)
    if (candidate["wheel_sha256"] != _digest(candidate_sha256)
            or prior["wheel_sha256"] != _digest(prior_sha256)
            or file_sha256(probe_script) != _digest(probe_sha256)):
        raise _error("rehearsal_input_binding_mismatch")
    if candidate_sha256 == prior_sha256:
        raise _error("distinct_prior_artifact_required")
    if wheelhouse is not None:
        _plain(wheelhouse, directory=True)
    attempt = Path(tempfile.mkdtemp(prefix="rollback-", dir=workspace.resolve()))
    attempt.chmod(0o700)
    cache = attempt / "fixture-cache"
    cache.mkdir(mode=0o700)
    private_home = attempt / "home"
    private_home.mkdir(mode=0o700)
    env = {
        key: value for key, value in os.environ.items()
        if key.upper() in {"PATH", "SYSTEMROOT", "WINDIR", "COMSPEC", "PATHEXT"}
    }
    env.update({
        "HOME": str(private_home), "USERPROFILE": str(private_home),
        "APPDATA": str(private_home), "LOCALAPPDATA": str(private_home),
        "XDG_CACHE_HOME": str(private_home), "XDG_CONFIG_HOME": str(private_home),
        "TEMP": str(private_home), "TMP": str(private_home), "TMPDIR": str(private_home),
        "PIP_CONFIG_FILE": os.devnull, "PIP_NO_INDEX": "1", "PYTHONDONTWRITEBYTECODE": "1",
    })
    # Retain exact observer/probe/wheel bytes; no caller-provided path is installed in place.
    observer = attempt / "observer.py"
    observer.write_bytes(_read(Path(__file__)))
    probe = attempt / "probe.py"
    probe.write_bytes(_read(probe_script, MAX_JSON_BYTES))
    local_wheels = {}
    for role, wheel in (("candidate", candidate_wheel), ("prior", prior_wheel)):
        destination = attempt / role
        destination.mkdir()
        local = destination / wheel.name
        local.write_bytes(_read(wheel))
        if file_sha256(local) != (candidate_sha256 if role == "candidate" else prior_sha256):
            raise _error("artifact_changed_during_copy")
        local_wheels[role] = local
    if file_sha256(probe) != probe_sha256:
        raise _error("probe_changed_during_copy")
    receipt: dict[str, Any] = {
        "schema": "RollbackRehearsal/v1", "status": "NOT_RUN", "attempt_id": attempt.name,
        "candidate": candidate, "prior": prior, "probe_sha256": probe_sha256,
        "observer_sha256": file_sha256(observer), "steps": [], "cache_snapshots": {},
        "preserved_cache_snapshots": {},
        "old_reports_readable": False, "new_data_preserved": False,
        "new_reports_readable_by_prior": "NOT_RUN", "reason_codes": [],
        "scope": "synthetic_fixture_only", "os_sandbox": False,
    }
    python_paths: dict[str, Path] = {}

    def summary(snapshot: dict[str, dict[str, Any]]) -> dict[str, Any]:
        return {
            "sha256": _sha(_canonical(snapshot)), "files": len(snapshot),
            "bytes": sum(entry["size"] for entry in snapshot.values()),
        }

    def preserve(label: str, snapshot: dict[str, dict[str, Any]]) -> None:
        destination = attempt / f"preserved-{label}"
        destination.mkdir(mode=0o700)
        for name, expected in snapshot.items():
            encoded = _read(_under(cache, name), MAX_TREE_BYTES)
            if {"sha256": _sha(encoded), "size": len(encoded)} != expected:
                raise _error("fixture_changed_during_preservation")
            path = destination.joinpath(*name.split("/"))
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(encoded)
        if _inventory(destination) != snapshot:
            raise _error("preserved_fixture_mismatch")
        receipt["preserved_cache_snapshots"][label] = summary(snapshot)

    def command(name: str, args: list[str]) -> bool:
        outcome = _execute(args, attempt, env, timeout)
        receipt["steps"].append({"step": name, **outcome})
        if outcome["status"] != "PASS":
            receipt["reason_codes"].append(name + "_failed")
            return False
        return True

    def run() -> None:
        for role in ("prior", "candidate"):
            environment = attempt / f"{role}-venv"
            if not command(f"{role}_venv", [sys.executable, "-I", "-m", "venv", str(environment)]):
                return
            python = environment / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
            python_paths[role] = python
            install = [
                str(python), "-I", "-B", "-c", _OFFLINE_PIP_BOOTSTRAP,
                "install", "--isolated", "--no-index",
                "--disable-pip-version-check", "--no-input", "--no-cache-dir", "--no-compile",
                "--only-binary=:all:",
            ]
            if wheelhouse is not None:
                install.extend(["--find-links", str(wheelhouse.resolve())])
            if not command(f"{role}_install", [*install, str(local_wheels[role])]):
                return
            identity_path = attempt / f"{role}-identity.json"
            bootstrap = (
                "import runpy,sys; m=runpy.run_path(sys.argv[1]); "
                "m['write_receipt'](m['Path'](sys.argv[3]), "
                "m['installed_runtime_identity'](m['Path'](sys.argv[2])))"
            )
            if not command(f"{role}_identity", [
                str(python), "-I", "-B", "-c", bootstrap, str(observer),
                str(local_wheels[role]), str(identity_path),
            ]):
                return
            identity = _identity_receipt(read_json(identity_path))
            receipt[f"{role}_runtime"] = identity
        baseline = None
        extended = None
        baseline_reports = None
        new_reports = None
        for phase, role in (
            ("prior_seed", "prior"), ("prior_read", "prior"),
            ("candidate_extend", "candidate"), ("candidate_read", "candidate"),
            ("prior_after", "prior"),
        ):
            result = attempt / f"{phase}.json"
            if not command(phase, [
                str(python_paths[role]), "-I", "-B", "-c", _PROBE_BOOTSTRAP,
                str(probe), phase, str(cache), str(result),
            ]):
                return
            observed = _probe_result(result, phase)
            snapshot = _inventory(cache)
            receipt["cache_snapshots"][phase] = summary(snapshot)
            if phase == "prior_seed":
                if not snapshot or observed["new_reports"]:
                    raise _error("invalid_seed_fixture")
                baseline = snapshot
                baseline_reports = observed["existing_reports"]
                preserve("baseline", snapshot)
            elif observed["existing_reports"] != baseline_reports:
                raise _error("old_report_semantic_mismatch")
            if phase == "prior_read" and (snapshot != baseline or observed["new_reports"]):
                raise _error("prior_reader_modified_fixture")
            if phase == "candidate_extend":
                if baseline is None or any(snapshot.get(name) != value for name, value in baseline.items()):
                    raise _error("candidate_modified_existing_data")
                if set(snapshot) == set(baseline) or not observed["new_reports"]:
                    raise _error("candidate_new_data_required")
                if set(observed["new_reports"]) & set(observed["existing_reports"]):
                    raise _error("report_identity_collision")
                extended = snapshot
                new_reports = observed["new_reports"]
                preserve("candidate", snapshot)
            if phase in {"candidate_read", "prior_after"} and snapshot != extended:
                raise _error("rollback_reader_modified_data")
            if phase == "candidate_read" and observed["new_reports"] != new_reports:
                raise _error("new_report_semantic_mismatch")
        receipt["old_reports_readable"] = True
        receipt["new_data_preserved"] = True
        receipt["status"] = "PASS"

    try:
        run()
    except (ReleaseEvidenceError, OSError, KeyError, ValueError) as exc:
        code = str(exc) if isinstance(exc, ReleaseEvidenceError) else "rehearsal_observation_failed"
        receipt["reason_codes"].append(code)
    if receipt["status"] != "PASS":
        receipt["status"] = "FAIL"
    write_receipt(attempt / "rollback-receipt.json", receipt)
    return receipt
