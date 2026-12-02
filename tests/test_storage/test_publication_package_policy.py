"""Publication package policy binds new attempts without changing legacy wire bytes."""

import hashlib
import hmac
import json

import pytest
from pydantic import ValidationError

from bundleInspector.storage import publication_attempt as attempts
from bundleInspector.storage.job_repository import JobRepository
from bundleInspector.storage.publication_attempt import (
    PublicationAttemptError,
    PublicationBinding,
    PublicationPackagePolicy,
    publication_attempt_lease,
)

_KEY = bytes(range(32))
_JOB = "policy-job"
_ATTEMPT = "policy-attempt"
_CREATED = "2026-10-29T00:00:00+00:00"
_UPDATED = "2026-10-29T00:01:00+00:00"


def _canonical(value):
    return json.dumps(
        value, ensure_ascii=True, sort_keys=True, separators=(",", ":"), allow_nan=False,
    ).encode("ascii")


def _legacy_token(label, value):
    return hmac.new(
        _KEY, b"bundleinspector.publication-binding.v1\0" + label.encode("ascii")
        + b"\0" + _canonical(value), hashlib.sha256,
    ).hexdigest()


def _legacy_binding():
    # This is the complete pre-policy wire shape, independently of model defaults.
    return {
        "job_id": _JOB,
        "owner_ref": _legacy_token("owner", ["local", _JOB]),
        "checkpoint_generation": "1" * 64,
        "analysis_revision": "2" * 64,
        "original_report_id": "original-report",
        "completeness_digest": "3" * 64,
        "redaction_revision": "redaction-v2",
        "report_schema_revision": "report-v1",
        "requested_format": "json",
        "locale": "en",
        "allow_partial": False,
    }


def _legacy_payload(binding=None):
    binding = _legacy_binding() if binding is None else binding
    return {
        "schema_version": 1,
        "attempt_id": _ATTEMPT,
        "binding": binding,
        "report_id": "publication-" + _legacy_token("report", [_ATTEMPT, binding])[:32],
        "phase": "planned",
        "error_code": None,
        "output_state": "pending",
        "candidate": None,
        "previous": None,
        "created_at": _CREATED,
        "updated_at": _CREATED,
    }


def _signed(payload):
    authentication = hmac.new(
        _KEY, b"bundleinspector.publication-attempt.v1\0" + _canonical(payload), hashlib.sha256,
    ).hexdigest()
    return _canonical({"payload": payload, "authentication": authentication})


def _owned_cache(tmp_path):
    cache = tmp_path / "cache"
    JobRepository(cache).register_owner(_JOB, "local")
    (cache / _JOB / ".checkpoint-key").write_bytes(_KEY)
    return cache


@pytest.mark.parametrize("invalid", [
    {"max_bytes": 0},
    {"max_bytes": -1},
    {"max_bytes": 1024**4 + 1},
    {"max_bytes": True},
    {"max_bytes": 1.0},
    {"max_bytes": "1"},
    {"max_bytes": None},
    {"max_bytes": 1, "revision": "report-package-v1"},
    {"max_bytes": 1, "unexpected": True},
], ids=["zero", "negative", "above-limit", "bool", "float", "text", "null", "revision", "extra"])
def test_package_policy_rejects_invalid_wire_values(invalid):
    with pytest.raises(ValidationError):
        PublicationPackagePolicy.model_validate(invalid)


@pytest.mark.parametrize(("requested_format", "max_bytes"), [
    ("json", 1), ("sarif", 1024**4),
])
def test_package_policy_boundaries_are_preserved_in_binding_projection(requested_format, max_bytes):
    values = _legacy_binding()
    values.update({
        "requested_format": requested_format,
        "package_policy": {"revision": "report-package-v2", "max_bytes": max_bytes},
    })
    binding = PublicationBinding.model_validate(values)
    assert binding.record() == values
    assert type(binding.package_policy.max_bytes) is int
    with pytest.raises(ValidationError):
        binding.package_policy.max_bytes = 2


def test_html_binding_accepts_package_policy_and_keeps_legacy_html_bytes():
    values = {**_legacy_binding(), "requested_format": "html"}
    assert PublicationBinding.model_validate(values).record() == values
    enabled = PublicationBinding.model_validate({**values, "package_policy": {"max_bytes": 1024}})
    assert enabled.record() == {
        **values, "package_policy": {"revision": "report-package-v2", "max_bytes": 1024},
    }


def test_default_initialization_preserves_legacy_report_id_and_exact_journal_bytes(tmp_path, monkeypatch):
    cache = _owned_cache(tmp_path)
    monkeypatch.setattr(attempts, "_now", lambda: _CREATED)
    binding = PublicationBinding.model_validate(_legacy_binding())
    assert binding.package_policy is None
    assert binding.record() == _legacy_binding()
    # Explicit None has the same projection as an absent additive field.
    assert PublicationBinding.model_validate({
        **_legacy_binding(), "package_policy": None,
    }).record() == _legacy_binding()
    with publication_attempt_lease(cache, _JOB, "local", _ATTEMPT, create=True) as lease:
        record = lease.initialize(binding)
        expected = _legacy_payload()
        assert record.record() == expected
        assert lease.path.read_bytes() == _signed(expected)
        assert lease.read() == record


def test_genuinely_legacy_signed_attempt_reads_and_updates_without_wire_migration(tmp_path, monkeypatch):
    cache = _owned_cache(tmp_path)
    # No current model or writer constructs this historical signed payload.
    old_payload = _legacy_payload()
    old_bytes = _signed(old_payload)
    monkeypatch.setattr(attempts, "_now", lambda: _UPDATED)
    with publication_attempt_lease(cache, _JOB, "local", _ATTEMPT, create=True) as lease:
        lease.path.write_bytes(old_bytes)
        record = lease.read()
        assert record is not None
        assert record.binding.package_policy is None
        assert record.record() == old_payload
        assert lease.path.read_bytes() == old_bytes
        updated = lease.update(record, phase="failed", error_code="publication_failed")
        expected = {
            **old_payload, "phase": "failed", "error_code": "publication_failed",
            "updated_at": _UPDATED,
        }
        assert updated.report_id == old_payload["report_id"]
        assert updated.record() == expected
        assert lease.path.read_bytes() == _signed(expected)
        assert lease.read() == updated


def test_explicit_policy_changes_report_identity_and_is_authenticated(tmp_path, monkeypatch):
    cache = _owned_cache(tmp_path)
    monkeypatch.setattr(attempts, "_now", lambda: _CREATED)
    values = {
        **_legacy_binding(),
        "package_policy": {"revision": "report-package-v2", "max_bytes": 1024},
    }
    with publication_attempt_lease(cache, _JOB, "local", _ATTEMPT, create=True) as lease:
        record = lease.initialize(PublicationBinding.model_validate(values))
        expected = _legacy_payload(values)
        assert record.report_id != _legacy_payload()["report_id"]
        assert record.record() == expected
        assert lease.path.read_bytes() == _signed(expected)
        assert lease.read() == record


@pytest.mark.parametrize("change", ["add", "resize", "remove"])
def test_policy_changes_cannot_reuse_an_existing_report_identity(tmp_path, change):
    cache = _owned_cache(tmp_path)
    values = _legacy_binding()
    if change != "add":
        values["package_policy"] = {"revision": "report-package-v2", "max_bytes": 1024}
    with publication_attempt_lease(cache, _JOB, "local", _ATTEMPT, create=True) as lease:
        record = lease.initialize(PublicationBinding.model_validate(values))
        previous_bytes = lease.path.read_bytes()
        altered_values = dict(values)
        if change == "remove":
            altered_values.pop("package_policy")
        else:
            altered_values["package_policy"] = {
                "revision": "report-package-v2", "max_bytes": 2048,
            }
        altered = record.model_copy(update={
            "binding": PublicationBinding.model_validate(altered_values),
        })
        with pytest.raises(PublicationAttemptError, match="binding"):
            lease.write(altered)
        assert lease.path.read_bytes() == previous_bytes
        # Even a correctly authenticated changed payload must fail the binding check.
        altered_payload = {**record.record(), "binding": altered_values}
        lease.path.write_bytes(_signed(altered_payload))
        with pytest.raises(PublicationAttemptError, match="authentication or schema"):
            lease.read()
