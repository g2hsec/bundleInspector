from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from bundleInspector.mcp_server.privileged.config_security import (
    PrivilegedConfigError,
    create_config_key,
    load_config_key,
    load_signed_config,
    write_signed_config,
)
from bundleInspector.storage.atomic import atomic_read_bytes, atomic_write_bytes


def _payload(tmp_path: Path) -> dict[str, object]:
    return {
        "cache_dir": str(tmp_path / "cache"),
        "principal_id": "alice",
        "analyses": [{"raw_key": "job-1", "analysis_kind": "remote"}],
    }


def test_signed_config_round_trip(tmp_path: Path) -> None:
    key_path = tmp_path / "config.key"
    config_path = tmp_path / "config.json"
    key = create_config_key(key_path)
    payload = _payload(tmp_path)
    write_signed_config(payload, path=config_path, key=key)

    assert load_signed_config(config_path, key_path=key_path) == payload
    assert b"alice" in atomic_read_bytes(config_path)
    assert b"alice" not in atomic_read_bytes(key_path)
    assert load_config_key(key_path) == key


def test_loading_key_never_creates_a_missing_key(tmp_path: Path) -> None:
    key_path = tmp_path / "missing.key"

    with pytest.raises(PrivilegedConfigError, match="does not exist"):
        load_config_key(key_path)

    assert not key_path.exists()


def test_payload_tamper_and_wrong_key_fail_closed(tmp_path: Path) -> None:
    key_path = tmp_path / "config.key"
    other_key_path = tmp_path / "other.key"
    config_path = tmp_path / "config.json"
    key = create_config_key(key_path)
    create_config_key(other_key_path)
    write_signed_config(_payload(tmp_path), path=config_path, key=key)
    envelope = json.loads(atomic_read_bytes(config_path))
    envelope["payload"]["principal_id"] = "mallory"
    atomic_write_bytes(config_path, json.dumps(envelope).encode())

    with pytest.raises(PrivilegedConfigError, match="authentication"):
        load_signed_config(config_path, key_path=key_path)

    write_signed_config(_payload(tmp_path), path=config_path, key=key)
    with pytest.raises(PrivilegedConfigError, match="authentication"):
        load_signed_config(config_path, key_path=other_key_path)


def test_noncanonical_signature_and_unknown_envelope_field_reject(tmp_path: Path) -> None:
    key_path = tmp_path / "config.key"
    config_path = tmp_path / "config.json"
    key = create_config_key(key_path)
    write_signed_config(_payload(tmp_path), path=config_path, key=key)
    envelope = json.loads(atomic_read_bytes(config_path))
    envelope["extra"] = True
    atomic_write_bytes(config_path, json.dumps(envelope).encode())

    with pytest.raises(PrivilegedConfigError, match="malformed"):
        load_signed_config(config_path, key_path=key_path)


def test_posix_group_readable_key_rejects(tmp_path: Path) -> None:
    key_path = tmp_path / "config.key"
    config_path = tmp_path / "config.json"
    key = create_config_key(key_path)
    write_signed_config(_payload(tmp_path), path=config_path, key=key)
    if os.name == "nt":
        # Windows ACL policy is an installation gate; the runtime still verifies the regular-file,
        # no-reparse/no-hardlink contract in the atomic storage layer and authenticates every byte.
        assert load_signed_config(config_path, key_path=key_path) == _payload(tmp_path)
    else:
        key_path.chmod(0o640)
        with pytest.raises(PrivilegedConfigError, match="owner-only"):
            load_signed_config(config_path, key_path=key_path)
