"""Private spool codec, authenticated framing and exact cleanup ownership."""

import math
import os
import struct
from datetime import datetime, timedelta, timezone, tzinfo

import pytest
from pydantic import BaseModel
from pydantic_core import SchemaValidator

from bundleInspector.core.report_context import provision_dashboard_join_context
from bundleInspector.storage import report_record_spool as spool_module
from bundleInspector.storage.atomic import UnsafePathError
from bundleInspector.storage.models import (
    AssetProvenance,
    Cluster,
    Correlation,
    EdgeType,
    Finding,
    FindingSourceProtectionInterval,
    JSAsset,
    LoadMethod,
)
from bundleInspector.storage.report_record_spool import (
    ReportRecordSpool,
    SpoolIntegrityError,
    SpoolLimitError,
    SpoolUnsupported,
)
from tests.test_storage.test_report_streaming import _fixture


def _records():
    report = _fixture("mixed")
    provision_dashboard_join_context(report)
    report.assets[0].provenance = [AssetProvenance(
        url="https://example.test/source.js", method=LoadMethod.DYNAMIC_IMPORT,
    )]
    report.assets[0].content = b"\xff\x00provisional fixture content"
    report.assets[0].sourcemap_content = b"\xfe\x00map fixture"
    finding = report.findings[0]
    finding.source_protection_intervals = (FindingSourceProtectionInterval(
        file_hash="a" * 64, codepoint_start=1, codepoint_end=3,
    ),)
    finding.metadata["codec"] = {
        "tuple": (b"\xff", None, True, -2**4096, 1.5, "한글🙂\ud800"),
        "list": [False, {"enum": LoadMethod.INLINE}],
        "naive": datetime(2024, 11, 3, 1, 2, 3, 4, fold=1),
        "named": datetime(2024, 1, 1, tzinfo=timezone(timedelta(hours=5, microseconds=1), "fixture")),
        "timezone": timezone(timedelta(hours=-2), "west"),
        "nan": float("nan"),
    }
    finding.__dict__["__bundleinspector_redaction_proof"] = b"must not survive"
    correlation = Correlation(
        source_finding_id=finding.id, target_finding_id=report.findings[-1].id,
        edge_type=EdgeType.CONFIG, confidence=finding.confidence,
        reasoning="fixture relation", metadata={"tuple": (1, 2)},
    )
    return {
        "assets": report.assets[:1], "findings": report.findings[:2],
        "correlations": [correlation],
        "clusters": [Cluster(name="fixture", finding_ids=[finding.id])],
    }


def test_inert_codec_roundtrips_core_fields_and_fresh_replays(tmp_path, monkeypatch):
    records = _records()

    def forbidden(*_args, **_kwargs):
        raise AssertionError("codec invoked a public model/serializer hook")

    monkeypatch.setattr(BaseModel, "model_dump", forbidden)
    monkeypatch.setattr(Finding, "model_construct", forbidden)
    monkeypatch.setattr(Finding, "value_hash", property(forbidden))
    monkeypatch.setattr(JSAsset, "_serialize_bytes_b64", forbidden)
    with ReportRecordSpool(tmp_path, max_bytes=1024 * 1024) as spool:
        for kind, values in records.items():
            for value in values:
                spool.append(kind, value)
        spool.seal()
        spool.seal()
        for kind, values in records.items():
            replay = list(spool.iter_records(kind))
            assert spool.count(kind) == len(replay) == len(values)
            for old, new in zip(values, replay, strict=True):
                assert type(new) is type(old) and new is not old
                for name in type(old).__pydantic_fields__:
                    old_value, new_value = old.__dict__[name], new.__dict__[name]
                    if name == "metadata" and "codec" in old_value:
                        assert old_value["codec"].keys() == new_value["codec"].keys()
                        for key in old_value["codec"]:
                            if key == "nan":
                                assert math.isnan(new_value["codec"][key])
                            else:
                                assert new_value["codec"][key] == old_value["codec"][key]
                        assert new_value["codec"]["naive"].fold == 1
                        assert new_value["codec"]["named"].tzname() == "fixture"
                    else:
                        assert new_value == old_value
                assert "__bundleinspector_redaction_proof" not in new.__dict__
                assert new.__pydantic_fields_set__ == old.__pydantic_fields_set__
        first = spool.iter_records("findings")
        one = next(first)
        one.metadata["new"] = "changed consumer"
        second = list(spool.iter_records("findings"))
        assert "new" not in second[0].metadata
        assert len(list(first)) == len(records["findings"]) - 1
        stored = b"".join(path.read_bytes() for path in tmp_path.iterdir())
        assert b"provisional fixture content" not in stored
        assert b"must not survive" not in stored
        assert spool.size_bytes == sum(path.stat().st_size for path in tmp_path.iterdir())
    assert not list(tmp_path.iterdir())
    assert spool.closed and spool._cipher is None


def test_unsupported_shapes_do_not_call_unknown_hooks(tmp_path, monkeypatch):
    calls = []

    class TrapMeta(type):
        def __hash__(cls):
            calls.append("hash")
            raise AssertionError("unknown metaclass hash")

        def __eq__(cls, _other):
            calls.append("eq")
            raise AssertionError("unknown metaclass equality")

    class Trap(metaclass=TrapMeta):
        pass

    class CustomZone(tzinfo):
        def utcoffset(self, _value):
            calls.append("timezone")
            raise AssertionError("custom timezone hook")

    class FieldTrap:
        @property
        def alias(self):
            calls.append("field")
            raise AssertionError("custom field descriptor")

    with ReportRecordSpool(tmp_path, max_bytes=1024 * 1024) as spool:
        finding = _fixture("plain").findings[0]
        for unsupported in (Trap(), {"unsupported set"}, datetime(2024, 1, 1, tzinfo=CustomZone())):
            finding.metadata = {"unsupported": unsupported}
            with pytest.raises(SpoolUnsupported):
                spool.append("findings", finding)
        finding.metadata = {}
        with monkeypatch.context() as patch:
            patch.setitem(Finding.__pydantic_fields__, "title", FieldTrap())
            with pytest.raises(SpoolUnsupported):
                spool.append("findings", finding)
        with monkeypatch.context() as patch:
            patch.setitem(Finding.model_config, "extra", Trap())
            with pytest.raises(SpoolUnsupported):
                spool.append("findings", finding)
        assert calls == [] and spool.size_bytes == 0
        assert spool.count("findings") == 0
    assert not list(tmp_path.iterdir())


@pytest.mark.parametrize("suffix", ["Z", "+09:00", "-03:30"])
def test_native_json_timezone_roundtrip(tmp_path, suffix):
    stamp = SchemaValidator({"type": "datetime"}).validate_json(
        f'"2024-06-07T08:09:10.123456{suffix}"',
    )
    finding = _fixture("plain").findings[0]
    finding.created_at = stamp
    finding.metadata = {"zone": stamp.tzinfo}
    with ReportRecordSpool(tmp_path, max_bytes=1024 * 1024) as spool:
        spool.append("findings", finding)
        spool.seal()
        restored = next(spool.iter_records("findings"))
        assert restored.created_at == stamp
        assert restored.created_at.isoformat() == stamp.isoformat()
        assert restored.created_at.tzname() == stamp.tzname()
        assert restored.metadata["zone"].utcoffset(None) == stamp.utcoffset()
        assert restored.metadata["zone"].tzname(None) == stamp.tzname()


def test_record_limit_and_state_order_preserve_existing_frames(tmp_path):
    with ReportRecordSpool(tmp_path, max_bytes=1024 * 1024, max_record_bytes=4096) as spool:
        small = Cluster(name="small")
        spool.append("clusters", small)
        before = spool.size_bytes
        with pytest.raises(SpoolLimitError) as caught:
            spool.append("clusters", Cluster(name="large", description="x" * 5000))
        assert caught.value.scope == "record" and caught.value.max_bytes == 4096
        assert spool.size_bytes == before and spool.count("clusters") == 1
        with pytest.raises(SpoolIntegrityError):
            spool.iter_records("clusters")
        with pytest.raises(SpoolIntegrityError):
            spool.append("assets", JSAsset(url="https://example.test/file.js"))
        spool.seal()
        assert [value.name for value in spool.iter_records("clusters")] == ["small"]
        with pytest.raises(SpoolIntegrityError):
            spool.append("clusters", small)


def test_ciphertext_quota_exact_boundary_and_global_cap(tmp_path):
    record = Cluster(name="quota fixture")
    with ReportRecordSpool(tmp_path, max_bytes=1024 * 1024) as probe:
        probe.append("clusters", record)
        exact = probe.size_bytes
    with ReportRecordSpool(tmp_path, max_bytes=exact) as accepted:
        accepted.append("clusters", record)
        accepted.seal()
        assert accepted.size_bytes == exact
        assert list(accepted.iter_records("clusters"))[0].name == record.name
    with ReportRecordSpool(tmp_path, max_bytes=exact - 1) as rejected:
        with pytest.raises(SpoolLimitError) as caught:
            rejected.append("clusters", record)
        assert (caught.value.size_bytes, caught.value.max_bytes, caught.value.scope) == (exact, exact - 1, "total")
        assert rejected.size_bytes == 0 and not rejected._files
    with ReportRecordSpool(tmp_path, max_bytes=2**63) as capped:
        assert capped.max_bytes == 32 * 1024**3
        capped.seal()
        assert list(capped.iter_records("findings")) == []


@pytest.mark.parametrize("damage", ["ciphertext", "ordinal", "oversized_length", "truncate", "trailing"])
def test_authenticated_frames_reject_damage_before_replay(tmp_path, damage):
    with ReportRecordSpool(tmp_path, max_bytes=1024 * 1024) as spool:
        spool.append("clusters", Cluster(name="auth fixture"))
        spool.seal()
        owned = spool._files["clusters"]
        start = len(spool_module._MAGIC) + 1
        if damage == "ciphertext":
            owned.handle.seek(start + spool_module._FRAME.size)
            value = owned.handle.read(1)
            owned.handle.seek(-1, 1)
            owned.handle.write(bytes((value[0] ^ 1,)))
        elif damage == "ordinal":
            owned.handle.seek(start + 4)
            owned.handle.write(struct.pack(">Q", 1))
        elif damage == "oversized_length":
            owned.handle.seek(start)
            owned.handle.write(struct.pack(">I", 2**32 - 1))
        elif damage == "truncate":
            owned.handle.truncate(owned.size - 1)
        else:
            owned.handle.seek(0, 2)
            owned.handle.write(b"trailing")
        with pytest.raises(SpoolIntegrityError):
            list(spool.iter_records("clusters"))
        with pytest.raises(SpoolIntegrityError):
            spool.iter_records("clusters")
    assert not list(tmp_path.iterdir())


@pytest.mark.parametrize("boundary", ["fdopen", "fstat"])
def test_creation_failure_adopts_and_cleans_original_descriptor(tmp_path, monkeypatch, boundary):
    descriptor = []
    real_mkstemp, real_fstat = spool_module.tempfile.mkstemp, os.fstat
    failure = OSError("fixture creation failure")
    failed = False

    def create(*args, **kwargs):
        result = real_mkstemp(*args, **kwargs)
        descriptor.append(result[0])
        return result

    def fdopen(*_args, **_kwargs):
        raise failure

    def fstat(value):
        nonlocal failed
        if descriptor and value == descriptor[0] and not failed:
            failed = True
            raise failure
        return real_fstat(value)

    monkeypatch.setattr(spool_module.tempfile, "mkstemp", create)
    monkeypatch.setattr(spool_module.os, boundary, fdopen if boundary == "fdopen" else fstat)
    with ReportRecordSpool(tmp_path, max_bytes=1024 * 1024) as spool:
        with pytest.raises(OSError) as caught:
            spool.append("clusters", Cluster(name="fixture"))
        assert caught.value is failure
    assert descriptor and not list(tmp_path.iterdir())
    with pytest.raises(OSError):
        real_fstat(descriptor[0])


def test_cleanup_closes_handle_and_does_not_unlink_foreign_identity(tmp_path):
    spool = ReportRecordSpool(tmp_path, max_bytes=1024 * 1024)
    spool.append("clusters", Cluster(name="owned"))
    owned = spool._files["clusters"]
    original = owned.path
    foreign = tmp_path / "foreign.txt"
    foreign.write_bytes(b"keep foreign file")
    # A mismatching pathname exercises the same identity guard on Windows,
    # where the still-open original handle prevents a real rename replacement.
    owned.path = foreign
    with pytest.raises(UnsafePathError):
        spool.close()
    assert owned.handle.closed and spool.closed and spool._cipher is None
    assert foreign.read_bytes() == b"keep foreign file"
    assert original.exists()
    original.unlink()
    spool.close()
