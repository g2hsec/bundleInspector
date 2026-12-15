"""Frozen governance corpus and artifact publication contracts."""

from __future__ import annotations

import base64
import hashlib
import io
import json
import shutil
import subprocess
import sys
import zipfile
from pathlib import Path

import pytest

from bundleInspector.validation import metrics as metrics_module
from bundleInspector.validation.metrics import _analyze_case, load_manifest
from scripts import build_heldout_governance_corpus as builder
from scripts import update_heldout_governance_artifact as updater
from tests.fixtures.runtime_traits import ZLIB_NG


def _archive_entries(content: bytes) -> tuple[bytes, list[tuple[object, ...]]]:
    """The archive comment and every entry's name, order, metadata and decoded bytes."""
    with zipfile.ZipFile(io.BytesIO(content)) as archive:
        return archive.comment, [
            (
                info.filename,
                info.date_time,
                info.compress_type,
                info.flag_bits,
                info.create_system,
                info.external_attr,
                info.extra,
                info.comment,
                info.CRC,
                info.file_size,
                archive.read(info),
            )
            for info in archive.infolist()
        ]


def _tree_bytes(root: Path) -> dict[str, bytes]:
    return {
        path.relative_to(root).as_posix(): path.read_bytes()
        for path in sorted(root.rglob("*"))
        if path.is_file()
    }


def test_builder_reproduces_reviewed_manifest_gates_and_assets(tmp_path: Path) -> None:
    generated = tmp_path / "corpus"

    case_count, label_count = builder.build_corpus(generated)

    expected = _tree_bytes(updater.DEFAULT_SOURCE / "corpus")
    expected.pop("baseline.json")
    actual = _tree_bytes(generated)
    assert case_count == 13
    assert label_count == 2_772
    manifest = [
        json.loads(line)
        for line in (generated / "manifest.jsonl").read_text(encoding="utf-8").splitlines()
    ]
    config_positive_cases = {
        entry["case_id"]
        for entry in manifest
        if any(label["category"] == "config" for label in entry["labels"])
    }
    config_negative_cases = {
        entry["case_id"]
        for entry in manifest
        if entry.get("negative_opportunities", {}).get("config") == 250
    }
    assert config_positive_cases == {
        "governance-config-public",
        "governance-surface-b",
    }
    assert config_negative_cases == {
        "governance-config-negative",
        "governance-probable-b",
    }
    assert (
        sum(label["category"] == "config" for entry in manifest for label in entry["labels"]) == 550
    )
    assert {
        subtype: sum(
            label.get("subtype") == subtype for entry in manifest for label in entry["labels"]
        )
        for subtype in builder.CONFIG_SUBTYPES
    } == dict.fromkeys(builder.CONFIG_SUBTYPES, 50)
    assert {
        subtype: sum(
            int(entry.get("negative_opportunities", {}).get(f"config/{subtype}", 0))
            for entry in manifest
        )
        for subtype in builder.CONFIG_SUBTYPES
    } == dict.fromkeys(builder.CONFIG_SUBTYPES, 500)
    assert all(entry["labels"] for entry in manifest)
    assert actual == expected


def test_frozen_builder_carries_step45_semantic_oracles_without_new_cases(
    tmp_path: Path,
) -> None:
    generated = tmp_path / "corpus"
    case_count, _label_count = builder.build_corpus(generated)
    entries = {
        entry["case_id"]: entry
        for entry in (
            json.loads(line)
            for line in (generated / "manifest.jsonl").read_text(encoding="utf-8").splitlines()
        )
    }

    assert case_count == 13

    endpoint = entries["governance-endpoint-batch"]
    encoded_endpoint_values = {
        "/frozen/encoded/direct",
        "/frozen/encoded/parameter",
        "/frozen/encoded/array",
        "/frozen/encoded/object",
        "/frozen/encoded/optional",
    }
    credential_endpoint = "/frozen/encoded/credential?access_token=RnJvemVuOVRva2VuN1ZhbHVlMjlQ"
    assert encoded_endpoint_values | {credential_endpoint} <= {
        label["value"]
        for label in endpoint["labels"]
        if label["category"] == "endpoint" and label.get("subtype") == "api_endpoint"
    }
    endpoint_source = (generated / endpoint["asset"]).read_text(encoding="utf-8")
    endpoint_labels = {
        label["value"]: label["line"]
        for label in endpoint["labels"]
        if label["category"] == "endpoint"
        and label.get("subtype") == "api_endpoint"
        and label["value"] in encoded_endpoint_values
    }
    endpoint_secret_forbidden = {
        (item["value"], item["line"])
        for item in endpoint["forbidden"]
        if item["category"] == "secret" and item.get("subtype") == "potential_secret"
    }
    assert endpoint_labels.keys() == encoded_endpoint_values
    for endpoint_value, line in endpoint_labels.items():
        encoded = base64.b64encode(endpoint_value.encode("ascii")).decode("ascii")
        assert endpoint_value not in endpoint_source
        assert encoded in endpoint_source.splitlines()[line - 1]
        assert (encoded, line) in endpoint_secret_forbidden

    credential_value = "RnJvemVuOVRva2VuN1ZhbHVlMjlQ"
    decoded_credential_endpoint = f"/frozen/encoded/credential?access_token={credential_value}"
    encoded_credential_endpoint = base64.b64encode(
        decoded_credential_endpoint.encode("ascii")
    ).decode("ascii")
    credential_endpoint_labels = [
        label
        for label in endpoint["labels"]
        if label["category"] == "endpoint"
        and label.get("subtype") == "api_endpoint"
        and label["value"] == credential_endpoint
    ]
    credential_secret_labels = [
        label
        for label in endpoint["labels"]
        if label["category"] == "secret"
        and label.get("subtype") == "potential_secret"
        and label["value"] == encoded_credential_endpoint
    ]
    assert len(credential_endpoint_labels) == len(credential_secret_labels) == 1
    credential_line = credential_endpoint_labels[0]["line"]
    assert credential_line == credential_secret_labels[0]["line"]
    credential_source_line = endpoint_source.splitlines()[credential_line - 1]
    assert encoded_credential_endpoint in credential_source_line
    assert decoded_credential_endpoint not in endpoint_source
    assert credential_endpoint not in endpoint_source
    direct_endpoint_line = next(
        label["line"]
        for label in endpoint["labels"]
        if label["category"] == "endpoint"
        and label.get("subtype") is None
        and label["value"].startswith("/svc/frozen/catalog/")
    )
    assert credential_line < direct_endpoint_line
    assert {
        (
            item["category"],
            item.get("subtype"),
            item["value"],
            item.get("line"),
        )
        for item in endpoint["forbidden"]
    } >= {
        ("endpoint", "api_endpoint", "/frozen/encoded/credential?access_token=***redacted***", credential_line),
        ("secret", "potential_secret", credential_value, credential_line),
    }

    sdk_cases = {
        "governance-surface-b": (
            "launchdarkly-js-client-sdk",
            "RnJvemVuTEQ5VmFyaWFudEtleTI5",
            'governanceFlags.variation("RnJvemVuTEQ5VmFyaWFudEtleTI5",false);',
        ),
        "governance-surface-a": (
            "@splitsoftware/splitio",
            "RnJvemVuU3BsaXQ5VmFyaWFudEtleTMx",
            'frozenSplitClient.getTreatment("RnJvemVuU3BsaXQ5VmFyaWFudEtleTMx");',
        ),
        "governance-config-public": (
            "configcat-js",
            "RnJvemVuQ29uZmlnQ2F0OVZhcmlhbnRLZXk",
            'frozenConfigCatClient.getValue("RnJvemVuQ29uZmlnQ2F0OVZhcmlhbnRLZXk",false);',
        ),
    }
    for case_id, (provider_module, key, canonical_call) in sdk_cases.items():
        sdk = entries[case_id]
        source = (generated / sdk["asset"]).read_text(encoding="utf-8")
        assert provider_module in source
        assert canonical_call in source
        assert sum(module in source for module, _key, _call in sdk_cases.values()) == 1
        assert any(
            label["category"] == "flag"
            and label.get("subtype") == "flag_sdk"
            and label["value"] == key
            for label in sdk["labels"]
        )
        assert any(
            item["category"] == "secret"
            and item.get("subtype") == "potential_secret"
            and item["value"] == key
            for item in sdk["forbidden"]
        )
    configcat_entry = entries["governance-config-public"]
    assert not any(
        label["category"] == "flag"
        and label.get("subtype") == "flag_sdk"
        and label["value"] == "synthetic-frozen-sdk-key"
        for label in configcat_entry["labels"]
    )
    assert any(
        item["category"] == "flag"
        and item.get("subtype") == "flag_sdk"
        and item["value"] == "synthetic-frozen-sdk-key"
        for item in configcat_entry["forbidden"]
    )
    assert configcat_entry["negative_opportunities"]["flag"] >= 1
    assert configcat_entry["negative_opportunities"]["flag/flag_sdk"] >= 1

    literal_flags = {
        label["value"]
        for label in entries["governance-surface-a"]["labels"]
        if label["category"] == "flag" and label.get("subtype") == "feature_flag"
    }
    literal_secret_forbidden = {
        item["value"]
        for item in entries["governance-surface-a"]["forbidden"]
        if item["category"] == "secret"
        and item.get("subtype") == "potential_secret"
        and item["value"].startswith("feature_flag_")
    }
    assert len(literal_flags) == 25
    assert literal_secret_forbidden == literal_flags

    typed = entries["governance-config-negative"]
    assert typed["language"] == "typescript"
    assert typed["asset"].endswith(".ts")
    assert {
        "/frozen/pages/admin",
        "/frozen/pages/settings",
        "/frozen/pages/audit?tab=users",
        "/frozen/pages/login?redirect=https://example.test/after",
        "/frozen/paths/audit",
        "/frozen/paths/billing",
        "/frozen/paths/profile#security",
    } <= {
        label["value"]
        for label in typed["labels"]
        if label["category"] == "endpoint" and label.get("subtype") == "client_route"
    }
    assert {
        "/frozen/status/admin",
        "/frozen/status/ready",
    } <= {
        item["value"]
        for item in typed["forbidden"]
        if item["category"] == "endpoint" and item.get("subtype") == "client_route"
    }

    route = entries["governance-contract-batch-a"]
    route_source = (generated / route["asset"]).read_text(encoding="utf-8")
    assert "var PATHS;" in route_source
    assert "(function(PATHS)" in route_source
    assert "FrozenCompiledRoutes" not in route_source
    assert 'PATHS["Admin"]="/frozen/compiled/admin-v3";' in route_source
    assert 'PATHS["Audit"]="/frozen/compiled/audit?tab=users";' in route_source
    assert 'PATHS["Profile"]="/frozen/compiled/profile#security";' in route_source
    assert {
        "/frozen/compiled/admin-v3",
        "/frozen/compiled/audit?tab=users",
        "/frozen/compiled/profile#security",
        "/frozen/compiled/settings",
        "/frozen/snapshot/v2/admin",
        "/frozen/snapshot/v2/settings",
    } <= {
        label["value"]
        for label in route["labels"]
        if label["category"] == "endpoint" and label.get("subtype") == "client_route"
    }
    assert {
        "/frozen/compiled/admin-v1",
        "/frozen/compiled/admin-v2",
        "/frozen/snapshot/v1/admin",
        "/frozen/snapshot/v1/settings",
    } <= {
        item["value"]
        for item in route["forbidden"]
        if item["category"] == "endpoint" and item.get("subtype") == "client_route"
    }
    assert {
        "/settings",
        "/frozen/compiled/settings",
        "/frozen/compiled/audit?tab=users",
        "/frozen/compiled/profile#security",
        "/frozen/snapshot/v2/settings",
    } <= {
        item["value"]
        for item in route["forbidden"]
        if item["category"] == "flag" and item.get("subtype") == "config_endpoint"
    }

    object_route = entries["governance-contract-batch-b"]
    object_source = (generated / object_route["asset"]).read_text(encoding="utf-8")
    assert 'const Pages={Admin:"/frozen/object/admin"' in object_source
    assert "const PATHS=Object.freeze(" in object_source
    assert {
        "/frozen/object/admin",
        "/frozen/object/settings",
        "/frozen/object-freeze/audit",
        "/frozen/object-freeze/billing",
    } <= {
        label["value"]
        for label in object_route["labels"]
        if label["category"] == "endpoint" and label.get("subtype") == "client_route"
    }
    encoded_state_negative_values = {
        "/frozen/encoded/eval-optional-poison",
        "/frozen/encoded/call-mutated",
        "/frozen/encoded/bind-mutated",
        "/frozen/encoded/stale-array",
    }
    encoded_state_forbidden = {
        (item["value"], item["line"])
        for item in object_route["forbidden"]
        if item["category"] == "endpoint"
        and item.get("subtype") == "api_endpoint"
        and item["value"] in encoded_state_negative_values
    }
    assert {value for value, _line in encoded_state_forbidden} == (encoded_state_negative_values)
    for endpoint_value, line in encoded_state_forbidden:
        encoded = base64.b64encode(endpoint_value.encode("ascii")).decode("ascii")
        source_line = object_source.splitlines()[line - 1]
        assert endpoint_value not in object_source
        assert encoded in source_line
    assert 'eval?.("var atob=value=>value")' in object_source
    assert "atob.call=()=>'/not-api'" in object_source
    assert "atob.bind=()=>()=>'/not-api'" in object_source
    assert "values[0]='/assets/not-api.js'" in object_source

    dynamic_route = entries["governance-probable-b"]
    dynamic_source = (generated / dynamic_route["asset"]).read_text(encoding="utf-8")
    assert dynamic_route["completeness"] == {"must_not_be_partial": False}
    assert 'AppNavigation[dynamicRouteMember]="/frozen/dynamic/admin-v2";' in dynamic_source
    assert {
        "/frozen/dynamic/admin-v1",
        "/frozen/dynamic/settings",
        "/frozen/dynamic/admin-v2",
        "?tab=frozen",
        "#security",
        "/assets/frozen.svg?v=1",
        "/assets/frozen.js#main",
        "/frozen/negative/admin",
        "/frozen/negative/single",
    } <= {
        item["value"]
        for item in dynamic_route["forbidden"]
        if item["category"] == "endpoint" and item.get("subtype") == "client_route"
    }

    shadow = entries["governance-confirmed-boundary"]
    assert any(
        item["category"] == "sink"
        and item.get("subtype") == "taint_flow"
        and item.get("value") == "URL/location -> innerhtml="
        and isinstance(item.get("line"), int)
        for item in shadow["forbidden"]
    )


def test_frozen_dynamic_route_case_requires_bounded_incompleteness(
    tmp_path: Path,
) -> None:
    generated = tmp_path / "corpus"
    builder.build_corpus(generated)
    case = next(
        case for case in load_manifest(generated) if case.case_id == "governance-probable-b"
    )

    predictions, partial, errors, incomplete, *_rest = _analyze_case(case)
    dynamic_values = {
        "/frozen/dynamic/admin-v1",
        "/frozen/dynamic/settings",
        "/frozen/dynamic/admin-v2",
    }

    assert not partial
    assert errors == []
    assert not {
        prediction.value
        for prediction in predictions
        if prediction.category == "endpoint"
        and prediction.subtype == "client_route"
        and prediction.value in dynamic_values
    }
    assert incomplete == [
        {
            "component": "endpoint_detector",
            "rule_id": "endpoint-detector",
            "phase": "http_provenance",
            "reason": "member_update_semantics_unresolved",
            "partial_results": True,
            "limit": 0,
            "coverage_preserved": True,
        },
        {
            "component": "endpoint_detector",
            "rule_id": "endpoint-detector",
            "phase": "http_provenance",
            "reason": "ambient_property_read_unresolved",
            "partial_results": True,
            "limit": 0,
            "coverage_preserved": True,
        },
        {
            "component": "route_detector",
            "reason": "route_catalog_dynamic_mutation",
            "partial_results": True,
            "declaration_name": "AppNavigation",
            "mutation_kind": "computed_member_assignment",
            "line": 361,
        }
    ]


def test_frozen_encoded_endpoint_oracles_are_executable(tmp_path: Path) -> None:
    generated = tmp_path / "corpus"
    builder.build_corpus(generated)
    cases = load_manifest(generated)

    positive = next(case for case in cases if "encoded-static-endpoint" in case.tags)
    positive_predictions = _analyze_case(positive)[0]
    expected_endpoints = {
        (label.value, label.method, label.line)
        for label in positive.labels
        if label.category == "endpoint"
        and label.subtype == "api_endpoint"
        and label.line is not None
    }
    predicted_endpoints = {
        (prediction.value, prediction.method, prediction.line)
        for prediction in positive_predictions
        if prediction.category == "endpoint" and prediction.subtype == "api_endpoint"
    }
    assert expected_endpoints <= predicted_endpoints

    negative = next(case for case in cases if "atob-static-state" in case.tags)
    negative_predictions = _analyze_case(negative)[0]
    forbidden_lines = {
        item.line
        for item in negative.forbidden
        if item.category == "endpoint"
        and item.subtype == "api_endpoint"
        and item.line is not None
    }
    assert not {
        prediction.line
        for prediction in negative_predictions
        if prediction.category == "endpoint"
        and prediction.subtype == "api_endpoint"
        and prediction.line in forbidden_lines
    }


def test_frozen_route_corpus_does_not_duplicate_config_endpoints(
    tmp_path: Path,
) -> None:
    generated = tmp_path / "corpus"
    builder.build_corpus(generated)
    case = next(
        case for case in load_manifest(generated) if case.case_id == "governance-contract-batch-a"
    )

    predictions = _analyze_case(case)[0]
    assert not {
        prediction.value
        for prediction in predictions
        if prediction.category == "flag" and prediction.subtype == "config_endpoint"
    }


def test_committed_artifact_is_byte_reproducible_and_default_gate_passes(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    source = tmp_path / "source"
    shutil.copytree(updater.DEFAULT_SOURCE, source)
    (source / "heldout.json").unlink()
    archive = tmp_path / "frozen-governance.zip"
    checksum = tmp_path / "frozen-governance.sha256"
    case_diagnostics = {}
    original_analyze = metrics_module._analyze_case

    def observe_diagnostics(case):
        result = original_analyze(case)
        assert case.case_id not in case_diagnostics
        case_diagnostics[case.case_id] = result[3]
        return result

    monkeypatch.setattr(metrics_module, "_analyze_case", observe_diagnostics)

    digest = updater.publish_artifact(source, archive, checksum)

    # Pin every ordered diagnostic and budget while all original label,
    # forbidden-result, parser and graph checks run through the real gate.
    assert len(case_diagnostics) == 13
    diagnostic_bytes = json.dumps(
        case_diagnostics, sort_keys=True, separators=(",", ":"),
    ).encode("utf-8")
    # Re-pinned 2026-12-14: `governance-confirmed-boundary` gains one
    # `location_urls/member_paths: member_path_budget_exhausted` note (limit 8): its script writes
    # one global member path 300 times, above the 8 writes per path that member-path resolution
    # keeps (modify_plan F03 §9.1 item 5). The other 12 cases' diagnostics are unchanged
    # (previous digest f04654fc...7774d).
    assert hashlib.sha256(diagnostic_bytes).hexdigest() == (
        "be21e5d5584058b76081322cf6fd35b23ae25f3d781ee976c19c0ce78c9f8478"
    )
    if ZLIB_NG:
        # The committed archive holds stock zlib's level-9 streams. zlib-ng (CPython 3.14's
        # Windows builds) writes different, equally valid ones, so the rebuild must match it entry
        # by entry, and its checksum file must name the rebuilt bytes.
        assert _archive_entries(archive.read_bytes()) == _archive_entries(
            updater.DEFAULT_ARCHIVE.read_bytes()
        )
        assert digest == hashlib.sha256(archive.read_bytes()).hexdigest()
        assert checksum.read_bytes() == f"{digest}  {archive.name}\n".encode("ascii")
    else:
        assert digest == hashlib.sha256(updater.DEFAULT_ARCHIVE.read_bytes()).hexdigest()
        assert archive.read_bytes() == updater.DEFAULT_ARCHIVE.read_bytes()
        assert checksum.read_bytes() == updater.DEFAULT_CHECKSUM.read_bytes()
    assert (source / "heldout.json").read_bytes() == (
        updater.DEFAULT_SOURCE / "heldout.json"
    ).read_bytes()
    completed = subprocess.run(
        [sys.executable, "scripts/run_heldout_detection_gate.py", "run"],
        cwd=updater.REPO_ROOT,
        check=False,
        capture_output=True,
        text=True,
    )
    payload = json.loads(completed.stdout)
    assert completed.returncode == 0
    assert completed.stderr == ""
    assert payload == {
        "case_count": 13,
        "passed": True,
        "reason": None,
        "schema_version": 2,
        "split": "held-out",
    }
    assert "governance-" not in completed.stdout


def test_publication_does_not_write_when_complete_gate_fails(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    source = tmp_path / "source"
    shutil.copytree(updater.DEFAULT_SOURCE, source)
    (source / "heldout.json").unlink()
    archive = tmp_path / "frozen-governance.zip"
    checksum = tmp_path / "frozen-governance.sha256"
    monkeypatch.setattr(
        updater.heldout,
        "execute_gate",
        lambda _bundle: {"passed": False},
    )

    with pytest.raises(ValueError, match="complete gate"):
        updater.publish_artifact(source, archive, checksum)

    assert not (source / "heldout.json").exists()
    assert not archive.exists()
    assert not checksum.exists()


def test_publication_restores_all_prior_files_when_second_promotion_fails(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    paths = tuple(tmp_path / name for name in ("metadata.json", "artifact.zip", "artifact.sha256"))
    old = (b"old-metadata", b"old-archive", b"old-checksum")
    new = (b"new-metadata", b"new-archive", b"new-checksum")
    for path, content in zip(paths, old, strict=True):
        path.write_bytes(content)
    original_replace = updater.os.replace
    failed = False

    def fail_second_stage(source: str | Path, destination: str | Path) -> None:
        nonlocal failed
        if not failed and Path(source).suffix == ".stage" and Path(destination) == paths[1]:
            failed = True
            raise OSError("injected governance promotion failure")
        original_replace(source, destination)

    monkeypatch.setattr(updater.os, "replace", fail_second_stage)

    with pytest.raises(OSError, match="injected"):
        updater._publish(paths, new, replace=True)

    assert tuple(path.read_bytes() for path in paths) == old
    assert list(tmp_path.glob(".*.stage")) == []
    assert list(tmp_path.glob(".*.backup")) == []
