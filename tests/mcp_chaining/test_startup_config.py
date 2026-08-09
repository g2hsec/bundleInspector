from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest
from pydantic import ValidationError

from bundleInspector.mcp_server.contract.analysis import AnalysisKind
from bundleInspector.mcp_server.contract.collaboration import ProducerMode
from bundleInspector.mcp_server.privileged.config_cli import main as config_cli_main
from bundleInspector.mcp_server.privileged.config_security import (
    create_config_key,
    write_signed_config,
)
from bundleInspector.mcp_server.privileged.grant import GrantTier
from bundleInspector.mcp_server.privileged.startup_config import (
    COLLABORATION_TOOL_ALLOWLIST,
    PASSIVE_TOOL_ALLOWLIST,
    STARTUP_PAYLOAD_SCHEMA_VERSION,
    CollaborationAnalysisConfig,
    LocalAssetSelector,
    LocalTargetMappingConfig,
    PrivilegedStartupConfig,
    StartupConfigError,
    derive_startup_runtime_keys,
    load_startup_runtime_spec,
)
from bundleInspector.storage.atomic import atomic_read_bytes, atomic_write_bytes

NOW = 1_000


@dataclass(frozen=True)
class _RuntimeClock:
    value: int = NOW


def _unchecked_runtime_clock(value: object) -> int:
    clock = _RuntimeClock()
    object.__setattr__(clock, "value", value)
    return clock.value


def _passive_grant(*, analyses: list[str], expiry: int = 2_000) -> dict[str, object]:
    return {
        "principal_id": "alice",
        "tier": "passive-privileged",
        "analysis_ids": analyses,
        "permitted_tools": [
            "list_authorized_analyses",
            "get_analysis_manifest",
            "query_findings",
        ],
        "expiry_epoch_seconds": expiry,
        "nonce": "passive-nonce-1",
        "policy_revision": "passive-policy-1",
    }


def _collaboration_grant(
    *,
    analyses: list[str],
    expiry: int = 1_900,
) -> dict[str, object]:
    return {
        "principal_id": "alice",
        "tier": "collaboration-privileged",
        "analysis_ids": analyses,
        "permitted_tools": [
            "create_validation_handoff",
            "get_collaboration_manifest",
            "append_validation_evidence",
            "query_validation_evidence",
            "append_feedback_assessment",
            "get_feedback_overlay",
        ],
        "expiry_epoch_seconds": expiry,
        "nonce": "collaboration-nonce-1",
        "policy_revision": "collaboration-policy-1",
    }


def _raw_asset_mapping() -> dict[str, object]:
    return {
        "selector": {"raw_asset_id": "asset-1"},
        "target_url": "https://example.test/static/app.js?a=1&b=2",
        "canonical_target_ref": "target-app-js",
        "observation_mode": "passive_observation",
        "issued_at": 900,
        "expires_at": 1_800,
    }


def _content_hash_mapping() -> dict[str, object]:
    return {
        "selector": {"content_hash": "a" * 64},
        "target_url": "http://127.0.0.1:8080/assets/app.js",
        "canonical_target_ref": "target-local-app-js",
        "observation_mode": "a1_manual",
        "issued_at": 950,
        "expires_at": 1_700,
    }


def _payload(tmp_path: Path, *, collaboration: bool = True) -> dict[str, object]:
    raw_keys = ["job-remote", "job-local"]
    payload: dict[str, object] = {
        "schema_version": STARTUP_PAYLOAD_SCHEMA_VERSION,
        "cache_dir": str((tmp_path / "cache").resolve()),
        "passive": {
            "grant": _passive_grant(analyses=raw_keys),
            "analyses": [
                {
                    "raw_key": "job-remote",
                    "report_id": "report-remote",
                    "analysis_kind": "remote",
                },
                {
                    "raw_key": "job-local",
                    "report_id": None,
                    "analysis_kind": "local",
                },
            ],
        },
    }
    if collaboration:
        payload["collaboration"] = {
            "grant": _collaboration_grant(analyses=raw_keys),
            "analyses": [
                {
                    "raw_key": "job-remote",
                    "report_id": "report-remote",
                    "analysis_kind": "remote",
                    "scope_claim_ref": "scope-remote",
                    "scope_claim_revision": "scope-revision-remote",
                    "allowed_producer_modes": ["passive_observation"],
                },
                {
                    "raw_key": "job-local",
                    "report_id": None,
                    "analysis_kind": "local",
                    "scope_claim_ref": "scope-local",
                    "scope_claim_revision": "scope-revision-local",
                    "allowed_producer_modes": ["passive_observation", "a1_manual"],
                    "local_target_mappings": [
                        _raw_asset_mapping(),
                        _content_hash_mapping(),
                    ],
                },
            ],
        }
    return payload


def _signed_paths(
    tmp_path: Path,
    payload: dict[str, object],
    *,
    stem: str = "startup",
) -> tuple[Path, Path, bytes]:
    key_path = tmp_path / f"{stem}.key"
    config_path = tmp_path / f"{stem}.json"
    key = create_config_key(key_path)
    write_signed_config(payload, path=config_path, key=key)
    return config_path, key_path, key


def _load(tmp_path: Path, payload: dict[str, object]) -> Any:
    config_path, key_path, _key = _signed_paths(tmp_path, payload)
    return load_startup_runtime_spec(
        config_path,
        key_path=key_path,
        now_epoch_seconds=NOW,
    )


def _passive(payload: dict[str, object]) -> dict[str, Any]:
    passive = payload["passive"]
    assert isinstance(passive, dict)
    return passive


def _collaboration(payload: dict[str, object]) -> dict[str, Any]:
    collaboration = payload["collaboration"]
    assert isinstance(collaboration, dict)
    return collaboration


def test_signed_passive_runtime_spec_and_domain_keys(tmp_path: Path) -> None:
    payload = _payload(tmp_path, collaboration=False)
    config_path, key_path, key = _signed_paths(tmp_path, payload)

    first = load_startup_runtime_spec(
        config_path,
        key_path=key_path,
        now_epoch_seconds=NOW,
    )
    second = load_startup_runtime_spec(
        config_path,
        key_path=key_path,
        now_epoch_seconds=NOW,
    )

    assert first.cache_dir == (tmp_path / "cache").resolve()
    assert first.passive_grant.tier is GrantTier.PASSIVE
    assert first.passive_grant.analysis_ids == ("job-remote", "job-local")
    assert first.passive_analyses[0].report_id == "report-remote"
    assert first.passive_analyses[1].report_id is None
    assert first.collaboration_grant is None
    assert first.collaboration_analyses == ()
    assert first.keys == second.keys == derive_startup_runtime_keys(
        key,
        principal_id="alice",
        passive_policy_revision="passive-policy-1",
        collaboration_policy_revision=None,
    )

    derived = tuple(vars(first.keys).values()) if hasattr(first.keys, "__dict__") else (
        first.keys.projector_key,
        first.keys.source_anchor_key,
        first.keys.disclosure_ledger_key,
        first.keys.audit_journal_key,
        first.keys.collaboration_key,
    )
    assert all(len(value) == 32 for value in derived)
    assert len(set(derived)) == 5
    assert key not in derived


def test_collaboration_bindings_preserve_only_authenticated_intent(tmp_path: Path) -> None:
    runtime = _load(tmp_path, _payload(tmp_path))

    assert runtime.collaboration_grant is not None
    assert runtime.collaboration_grant.tier is GrantTier.COLLABORATION
    remote, local = runtime.collaboration_analyses
    assert remote.analysis_kind is AnalysisKind.REMOTE
    assert remote.report_id == "report-remote"
    assert remote.allowed_producer_modes == (ProducerMode.PASSIVE_OBSERVATION,)
    assert remote.local_target_mappings == ()
    assert local.analysis_kind is AnalysisKind.LOCAL
    assert local.allowed_producer_modes == (
        ProducerMode.PASSIVE_OBSERVATION,
        ProducerMode.A1_MANUAL,
    )
    assert local.local_target_mappings[0].selector.raw_asset_id == "asset-1"
    assert local.local_target_mappings[1].selector.content_hash == "a" * 64
    assert local.local_target_mappings[0].observation_mode is ProducerMode.PASSIVE_OBSERVATION
    assert local.local_target_mappings[1].observation_mode is ProducerMode.A1_MANUAL

    dumped = local.local_target_mappings[0].model_dump(mode="json")
    forbidden = {
        "mapping_ref",
        "mapping_revision",
        "local_analysis_revision",
        "asset_ref",
        "expected_entity_revision",
        "source_revision",
        "transform_revision",
        "expected_entity_material_commitment",
        "target_revision",
        "verification_state",
        "authority",
    }
    assert forbidden.isdisjoint(dumped)


@pytest.mark.parametrize(
    ("location", "field", "value"),
    [
        ("root", "unknown", True),
        ("passive", "unknown", True),
        ("passive_analysis", "mapping_revision", "forged"),
        ("collaboration", "unknown", True),
        ("collaboration_analysis", "authority", "active"),
        ("mapping", "mapping_ref", "forged"),
        ("mapping", "verification_state", "server_verified_signed"),
        ("selector", "absolute_path", "C:/secret/app.js"),
    ],
)
def test_closed_schema_rejects_unknown_or_projection_fields(
    tmp_path: Path,
    location: str,
    field: str,
    value: object,
) -> None:
    payload = _payload(tmp_path)
    if location == "root":
        target: dict[str, Any] = payload
    elif location == "passive":
        target = _passive(payload)
    elif location == "passive_analysis":
        target = _passive(payload)["analyses"][0]
    elif location == "collaboration":
        target = _collaboration(payload)
    elif location == "collaboration_analysis":
        target = _collaboration(payload)["analyses"][0]
    elif location == "mapping":
        target = _collaboration(payload)["analyses"][1]["local_target_mappings"][0]
    else:
        target = _collaboration(payload)["analyses"][1]["local_target_mappings"][0]["selector"]
    target[field] = value

    with pytest.raises(StartupConfigError, match="closed runtime schema"):
        _load(tmp_path, payload)


def test_startup_payload_requires_explicit_supported_schema_version(tmp_path: Path) -> None:
    payload = _payload(tmp_path)
    del payload["schema_version"]
    with pytest.raises(StartupConfigError, match="closed runtime schema"):
        _load(tmp_path, payload)

    payload = _payload(tmp_path)
    payload["schema_version"] = "bundleinspector.privileged-startup/v1"
    with pytest.raises(
        StartupConfigError,
        match=r"v1.*unsupported.*re-sign.*v2",
    ):
        _load(tmp_path, payload)


def test_startup_json_schema_truthfully_pins_v2_commitments() -> None:
    encoded = json.dumps(PrivilegedStartupConfig.model_json_schema(), sort_keys=True)

    assert STARTUP_PAYLOAD_SCHEMA_VERSION in encoded
    assert "bundleinspector.privileged-startup/v1" not in encoded
    assert "dashboard_analysis_ref" in encoded
    assert "expected_analysis_revision" in encoded


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("raw_key", "job-other"),
        ("report_id", "report-other"),
        ("analysis_kind", "local"),
    ],
)
def test_collaboration_binding_must_exactly_match_passive(
    tmp_path: Path,
    field: str,
    value: object,
) -> None:
    payload = _payload(tmp_path)
    _collaboration(payload)["analyses"][0][field] = value
    if field == "raw_key":
        _collaboration(payload)["grant"]["analysis_ids"][0] = value

    with pytest.raises(StartupConfigError, match="closed runtime schema"):
        _load(tmp_path, payload)


def test_collaboration_principal_and_expiry_are_descendant_bounded(tmp_path: Path) -> None:
    payload = _payload(tmp_path)
    _collaboration(payload)["grant"]["principal_id"] = "mallory"
    with pytest.raises(StartupConfigError, match="closed runtime schema"):
        _load(tmp_path, payload)

    payload = _payload(tmp_path)
    _collaboration(payload)["grant"]["expiry_epoch_seconds"] = 2_001
    with pytest.raises(StartupConfigError, match="closed runtime schema"):
        _load(tmp_path, payload)


def test_grant_analysis_ids_are_exact_ordered_binding_set(tmp_path: Path) -> None:
    payload = _payload(tmp_path)
    _passive(payload)["grant"]["analysis_ids"] = ["job-local", "job-remote"]

    with pytest.raises(StartupConfigError, match="closed runtime schema"):
        _load(tmp_path, payload)


def test_duplicate_or_unsafe_analysis_identifiers_reject(tmp_path: Path) -> None:
    payload = _payload(tmp_path)
    _passive(payload)["analyses"][1]["raw_key"] = "job-remote"
    _passive(payload)["grant"]["analysis_ids"] = ["job-remote", "job-remote"]
    with pytest.raises(StartupConfigError, match="closed runtime schema"):
        _load(tmp_path, payload)

    payload = _payload(tmp_path)
    _passive(payload)["analyses"][0]["report_id"] = "../report"
    with pytest.raises(StartupConfigError, match="closed runtime schema"):
        _load(tmp_path, payload)


@pytest.mark.parametrize(
    ("section", "tools"),
    [
        ("passive", ["append_validation_evidence"]),
        ("passive", ["query_findings", "query_findings"]),
        ("passive", []),
        ("collaboration", ["get_source_slice"]),
        ("collaboration", ["unknown_tool"]),
        ("collaboration", ["get_feedback_overlay", "get_feedback_overlay"]),
    ],
)
def test_tier_tool_allowlists_are_exact_and_unique(
    tmp_path: Path,
    section: str,
    tools: list[str],
) -> None:
    payload = _payload(tmp_path)
    config = _passive(payload) if section == "passive" else _collaboration(payload)
    config["grant"]["permitted_tools"] = tools

    with pytest.raises(StartupConfigError, match="closed runtime schema"):
        _load(tmp_path, payload)

    assert "query_findings" in PASSIVE_TOOL_ALLOWLIST
    assert "append_validation_evidence" in COLLABORATION_TOOL_ALLOWLIST
    assert PASSIVE_TOOL_ALLOWLIST.isdisjoint(COLLABORATION_TOOL_ALLOWLIST)


def test_wrong_grant_tier_rejects(tmp_path: Path) -> None:
    payload = _payload(tmp_path)
    _passive(payload)["grant"]["tier"] = "active-privileged"
    with pytest.raises(StartupConfigError, match="closed runtime schema"):
        _load(tmp_path, payload)

    payload = _payload(tmp_path)
    _collaboration(payload)["grant"]["tier"] = "passive-privileged"
    with pytest.raises(StartupConfigError, match="closed runtime schema"):
        _load(tmp_path, payload)


@pytest.mark.parametrize(
    "selector",
    [
        {},
        {"raw_asset_id": "asset-1", "content_hash": "a" * 64},
        {"content_hash": "A" * 64},
        {"raw_asset_id": "../asset"},
    ],
)
def test_local_selector_requires_exactly_one_safe_branch(
    tmp_path: Path,
    selector: dict[str, str],
) -> None:
    payload = _payload(tmp_path)
    _collaboration(payload)["analyses"][1]["local_target_mappings"][0][
        "selector"
    ] = selector

    with pytest.raises(StartupConfigError, match="closed runtime schema"):
        _load(tmp_path, payload)


@pytest.mark.parametrize(
    "target_url",
    [
        "ftp://example.test/app.js",
        "HTTPS://example.test/app.js",
        "https://Example.test/app.js",
        "https://user:password@example.test/app.js",
        "https://example.test:443/app.js",
        "https://example.test/app.js#fragment",
        "https://example.test/a/../app.js",
        "https://example.test/a//app.js",
        "https://example.test/app.js?token=secret",
        "https://example.test/app.js?b=2&a=1",
        "https://example.test/app.js?a=1&a=2",
        "https://example.test\\@evil.test/app.js",
        " https://example.test/app.js",
        "https:///app.js",
        "https://example.test:99999/app.js",
    ],
)
def test_target_url_rejects_non_http_or_noncanonical_forms(
    tmp_path: Path,
    target_url: str,
) -> None:
    payload = _payload(tmp_path)
    _collaboration(payload)["analyses"][1]["local_target_mappings"][0][
        "target_url"
    ] = target_url

    with pytest.raises(StartupConfigError, match="closed runtime schema"):
        _load(tmp_path, payload)


def test_target_url_accepts_canonical_http_https_and_ipv6(tmp_path: Path) -> None:
    payload = _payload(tmp_path)
    mappings = _collaboration(payload)["analyses"][1]["local_target_mappings"]
    mappings[0]["target_url"] = "https://example.test/"
    mappings[1]["target_url"] = "http://[::1]:8080/app.js"

    runtime = _load(tmp_path, payload)
    loaded = runtime.collaboration_analyses[1].local_target_mappings
    assert loaded[0].target_url == "https://example.test/"
    assert loaded[1].target_url == "http://[::1]:8080/app.js"


def test_remote_mapping_and_disallowed_mapping_mode_reject(tmp_path: Path) -> None:
    payload = _payload(tmp_path)
    _collaboration(payload)["analyses"][0]["local_target_mappings"] = [
        _raw_asset_mapping()
    ]
    with pytest.raises(StartupConfigError, match="closed runtime schema"):
        _load(tmp_path, payload)

    payload = _payload(tmp_path)
    _collaboration(payload)["analyses"][1]["allowed_producer_modes"] = [
        "passive_observation"
    ]
    with pytest.raises(StartupConfigError, match="closed runtime schema"):
        _load(tmp_path, payload)


@pytest.mark.parametrize(
    "modes",
    [
        [],
        ["a1_manual", "passive_observation"],
        ["passive_observation", "passive_observation"],
        ["active"],
    ],
)
def test_allowed_producer_modes_are_closed_unique_and_canonical(
    tmp_path: Path,
    modes: list[str],
) -> None:
    payload = _payload(tmp_path)
    _collaboration(payload)["analyses"][1]["allowed_producer_modes"] = modes

    with pytest.raises(StartupConfigError, match="closed runtime schema"):
        _load(tmp_path, payload)


def test_expired_or_not_yet_valid_profiles_fail_closed(tmp_path: Path) -> None:
    payload = _payload(tmp_path, collaboration=False)
    _passive(payload)["grant"]["expiry_epoch_seconds"] = NOW
    with pytest.raises(StartupConfigError, match="passive startup grant is expired"):
        _load(tmp_path, payload)

    payload = _payload(tmp_path)
    _collaboration(payload)["grant"]["expiry_epoch_seconds"] = NOW
    for mapping in _collaboration(payload)["analyses"][1]["local_target_mappings"]:
        mapping["expires_at"] = NOW
    with pytest.raises(StartupConfigError, match="collaboration startup grant is expired"):
        _load(tmp_path, payload)

    payload = _payload(tmp_path)
    _collaboration(payload)["analyses"][1]["local_target_mappings"][0][
        "issued_at"
    ] = NOW + 1
    with pytest.raises(StartupConfigError, match="not yet valid"):
        _load(tmp_path, payload)

    payload = _payload(tmp_path)
    _collaboration(payload)["analyses"][1]["local_target_mappings"][0][
        "expires_at"
    ] = NOW
    with pytest.raises(StartupConfigError, match="local target mapping is expired"):
        _load(tmp_path, payload)


def test_mapping_cannot_outlive_collaboration_grant(tmp_path: Path) -> None:
    payload = _payload(tmp_path)
    _collaboration(payload)["analyses"][1]["local_target_mappings"][0][
        "expires_at"
    ] = 1_901

    with pytest.raises(StartupConfigError, match="closed runtime schema"):
        _load(tmp_path, payload)


def test_expiry_fields_reject_values_outside_json_safe_integer_range(tmp_path: Path) -> None:
    payload = _payload(tmp_path, collaboration=False)
    _passive(payload)["grant"]["expiry_epoch_seconds"] = 1 << 53
    with pytest.raises(ValidationError):
        PrivilegedStartupConfig.model_validate(payload)

    payload = _payload(tmp_path)
    _collaboration(payload)["analyses"][1]["local_target_mappings"][0][
        "expires_at"
    ] = 1 << 53
    with pytest.raises(ValidationError):
        PrivilegedStartupConfig.model_validate(payload)


@pytest.mark.parametrize("now", [True, -1, 1.5, (1 << 53)])
def test_startup_clock_is_an_exact_safe_integer(tmp_path: Path, now: object) -> None:
    payload = _payload(tmp_path, collaboration=False)
    config_path, key_path, _key = _signed_paths(tmp_path, payload)

    with pytest.raises(StartupConfigError, match="startup clock"):
        load_startup_runtime_spec(
            config_path,
            key_path=key_path,
            now_epoch_seconds=_unchecked_runtime_clock(now),
        )


def test_authentication_fails_before_closed_payload_validation(tmp_path: Path) -> None:
    payload = _payload(tmp_path)
    config_path, key_path, key = _signed_paths(tmp_path, payload)
    envelope = json.loads(atomic_read_bytes(config_path))
    envelope["payload"]["unknown"] = True
    atomic_write_bytes(config_path, json.dumps(envelope).encode())

    with pytest.raises(StartupConfigError, match="authentication"):
        load_startup_runtime_spec(
            config_path,
            key_path=key_path,
            now_epoch_seconds=NOW,
        )

    write_signed_config(envelope["payload"], path=config_path, key=key)
    with pytest.raises(StartupConfigError, match="closed runtime schema"):
        load_startup_runtime_spec(
            config_path,
            key_path=key_path,
            now_epoch_seconds=NOW,
        )


def test_wrong_config_key_fails_without_materializing_runtime(tmp_path: Path) -> None:
    payload = _payload(tmp_path)
    config_path, _key_path, _key = _signed_paths(tmp_path, payload)
    wrong_key_path = tmp_path / "wrong.key"
    create_config_key(wrong_key_path)

    with pytest.raises(StartupConfigError, match="authentication"):
        load_startup_runtime_spec(
            config_path,
            key_path=wrong_key_path,
            now_epoch_seconds=NOW,
        )


def test_domain_keys_change_with_master_and_reject_bad_master() -> None:
    context = {
        "principal_id": "alice",
        "passive_policy_revision": "passive-policy-1",
        "collaboration_policy_revision": "collaboration-policy-1",
    }
    first = derive_startup_runtime_keys(b"a" * 32, **context)
    second = derive_startup_runtime_keys(b"b" * 32, **context)

    assert first != second
    with pytest.raises(StartupConfigError, match="exactly 32 bytes"):
        derive_startup_runtime_keys(b"short", **context)


def test_domain_keys_bind_only_the_required_principal_and_policy_context() -> None:
    master = b"a" * 32
    baseline = derive_startup_runtime_keys(
        master,
        principal_id="alice",
        passive_policy_revision="passive-policy-1",
        collaboration_policy_revision="collaboration-policy-1",
    )
    other_principal = derive_startup_runtime_keys(
        master,
        principal_id="bob",
        passive_policy_revision="passive-policy-1",
        collaboration_policy_revision="collaboration-policy-1",
    )
    other_passive_policy = derive_startup_runtime_keys(
        master,
        principal_id="alice",
        passive_policy_revision="passive-policy-2",
        collaboration_policy_revision="collaboration-policy-1",
    )
    other_collaboration_policy = derive_startup_runtime_keys(
        master,
        principal_id="alice",
        passive_policy_revision="passive-policy-1",
        collaboration_policy_revision="collaboration-policy-2",
    )
    collaboration_absent = derive_startup_runtime_keys(
        master,
        principal_id="alice",
        passive_policy_revision="passive-policy-1",
        collaboration_policy_revision=None,
    )

    assert baseline != other_principal
    assert baseline.projector_key != other_principal.projector_key
    assert baseline.source_anchor_key != other_principal.source_anchor_key
    assert baseline.disclosure_ledger_key != other_principal.disclosure_ledger_key
    assert baseline.audit_journal_key != other_principal.audit_journal_key
    assert baseline.collaboration_key != other_principal.collaboration_key
    assert baseline.projector_key != other_passive_policy.projector_key
    assert baseline.source_anchor_key != other_passive_policy.source_anchor_key
    assert baseline.disclosure_ledger_key == other_passive_policy.disclosure_ledger_key
    assert baseline.audit_journal_key == other_passive_policy.audit_journal_key
    assert baseline.collaboration_key == other_passive_policy.collaboration_key
    assert baseline.collaboration_key != other_collaboration_policy.collaboration_key
    assert baseline.projector_key == other_collaboration_policy.projector_key
    assert baseline.source_anchor_key == other_collaboration_policy.source_anchor_key
    assert baseline.disclosure_ledger_key == other_collaboration_policy.disclosure_ledger_key
    assert baseline.audit_journal_key == other_collaboration_policy.audit_journal_key
    assert baseline.collaboration_key != collaboration_absent.collaboration_key


def test_existing_config_cli_signs_new_closed_payload_unchanged(tmp_path: Path) -> None:
    key_path = tmp_path / "cli.key"
    input_path = tmp_path / "payload.json"
    output_path = tmp_path / "signed.json"
    payload = _payload(tmp_path)
    _passive(payload)["analyses"][0]["report_id"] = None
    _collaboration(payload)["analyses"][0]["report_id"] = None
    input_path.write_text(json.dumps(payload), encoding="utf-8")

    assert config_cli_main(["init-key", "--key", str(key_path)]) == 0
    assert (
        config_cli_main(
            [
                "sign",
                "--key",
                str(key_path),
                "--input",
                str(input_path),
                "--output",
                str(output_path),
            ]
        )
        == 0
    )
    runtime = load_startup_runtime_spec(
        output_path,
        key_path=key_path,
        now_epoch_seconds=NOW,
    )
    assert runtime.passive_grant.principal_id == "alice"


def test_config_cli_rejects_v1_with_explicit_resign_migration(tmp_path: Path) -> None:
    key_path = tmp_path / "cli-v1.key"
    input_path = tmp_path / "payload-v1.json"
    output_path = tmp_path / "signed-v1.json"
    payload = _payload(tmp_path, collaboration=False)
    payload["schema_version"] = "bundleinspector.privileged-startup/v1"
    input_path.write_text(json.dumps(payload), encoding="utf-8")

    assert config_cli_main(["init-key", "--key", str(key_path)]) == 0
    with pytest.raises(ValueError, match=r"v1.*unsupported.*re-sign.*v2"):
        config_cli_main(
            [
                "sign",
                "--key",
                str(key_path),
                "--input",
                str(input_path),
                "--output",
                str(output_path),
            ]
        )
    assert not output_path.exists()


def test_public_config_types_are_closed_and_frozen() -> None:
    selector = LocalAssetSelector(raw_asset_id="asset-1")
    mapping = LocalTargetMappingConfig(
        selector=selector,
        target_url="https://example.test/app.js",
        canonical_target_ref="target-1",
        observation_mode=ProducerMode.PASSIVE_OBSERVATION,
        issued_at=1,
        expires_at=2,
    )
    analysis = CollaborationAnalysisConfig(
        raw_key="job-1",
        report_id="report-1",
        analysis_kind=AnalysisKind.LOCAL,
        scope_claim_ref="scope-1",
        scope_claim_revision="scope-revision-1",
        local_target_mappings=(mapping,),
    )

    with pytest.raises(ValidationError):
        LocalAssetSelector.model_validate({"raw_asset_id": "asset-1", "extra": True})
    with pytest.raises(ValidationError):
        analysis.__setattr__("raw_key", "job-2")
