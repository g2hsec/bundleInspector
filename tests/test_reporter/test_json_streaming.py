"""Incremental JSON retains the previous public bytes and redaction contract."""

import json

import pytest
from pydantic import computed_field, model_serializer

from bundleInspector.core.report_finalizer import normalize_report_completeness
from bundleInspector.reporter import json_reporter as reporting
from bundleInspector.reporter.json_reporter import CompactJSONReporter, JSONReporter
from bundleInspector.reporter.redaction import sanitize_report_copy
from bundleInspector.storage.models import (
    Category,
    Cluster,
    Confidence,
    Correlation,
    EdgeType,
    Evidence,
    Finding,
    JSAsset,
    Report,
    Severity,
)
from tests.fixtures.fake_secrets import FAKE_STRIPE_LIVE


def _report(count=3):
    findings = [Finding(
        id=f"finding-{i}", rule_id="fixture", category=Category.ENDPOINT,
        severity=Severity.LOW, confidence=Confidence.HIGH, title=f"fixture {i}",
        extracted_value=f"/fixture/{i}",
        evidence=Evidence(
            file_url="https://example.test/app.js", file_hash="a" * 64, line=i + 1,
            column=2, snippet=f'/*{FAKE_STRIPE_LIVE}*/fetch("/fixture/{i}");',
            original_file_url="https://example.test/src.ts", original_line=i + 2,
        ),
        metadata={"fixture": [None, True, False, 3, 4.5, {"text": "한글🙂\n\t\"\\"}],
                  "original_snippet": f'fetch("/fixture/{i}");'},
    ) for i in range(count)]
    findings.append(Finding(
        id="secret", rule_id="fixture-secret", category=Category.SECRET,
        severity=Severity.HIGH, confidence=Confidence.HIGH, title="fake fixture secret",
        extracted_value=FAKE_STRIPE_LIVE,
        evidence=Evidence(file_url="https://example.test/app.js", file_hash="a" * 64,
                          line=1, snippet=FAKE_STRIPE_LIVE),
    ))
    return Report(
        id="report", job_id="job", config={"fixture": "汉字🙂"}, findings=findings,
        assets=[JSAsset(
            id="asset", url="https://example.test/app.js", content=f"/*{FAKE_STRIPE_LIVE}*/".encode(),
            sourcemap_content=b'{"version":3}', size=10, content_hash="a" * 64,
        )],
        correlations=[Correlation(
            id="correlation", edge_type=list(EdgeType)[0], source_finding_id="finding-0",
            target_finding_id="secret", confidence=Confidence.MEDIUM, reasoning="fixture",
        )],
        clusters=[Cluster(id="cluster", name="fixture", finding_ids=[f.id for f in findings])],
    )


def _previous_output(reporter, report):
    """Reference implementation of the pre-streaming public serializer."""
    if reporter.mask_secrets:
        report = sanitize_report_copy(
            report, visible_chars=reporter.secret_visible_chars,
            include_raw_assets=reporter.include_raw, honor_existing_mask=False,
        )
    else:
        report = report.model_copy(deep=True)
    normalize_report_completeness(report)
    report.compute_summary()
    data = report.model_dump(
        mode="json", exclude_none=True,
        exclude=None if reporter.include_raw else {
            "assets": {"__all__": {"content", "sourcemap_content"}},
        },
    )
    for finding in data.get("findings", []):
        reporter._prefer_original_evidence(finding)
    return json.dumps(data, indent=reporter.indent, ensure_ascii=False)


@pytest.mark.parametrize("indent", [None, -1, 0, 2, 4])
@pytest.mark.parametrize("raw", [False, True])
@pytest.mark.parametrize("masked", [False, True])
async def test_streamed_and_string_output_match_previous_bytes(tmp_path, indent, raw, masked):
    report = _report()
    before = report.model_dump()
    reporter = JSONReporter(indent=indent, include_raw=raw, mask_secrets=masked)
    expected = _previous_output(reporter, report)
    assert reporter.generate(report) == expected
    assert "".join(reporter.iter_generate(report)) == expected
    output = await reporter.write(report, tmp_path / "out.json")
    assert output.read_bytes() == expected.encode("utf-8")
    assert report.model_dump() == before
    if masked:
        assert FAKE_STRIPE_LIVE in expected
    data = json.loads(expected)
    assert data["summary"]["total_findings"] == 4
    assert data["clusters"][0]["size"] == 4
    assert ("content" in data["assets"][0]) is raw


@pytest.mark.parametrize("reporter", [JSONReporter(), CompactJSONReporter()])
def test_empty_arrays_keep_exact_shape(reporter):
    report = Report(id="empty")
    assert reporter.generate(report) == _previous_output(reporter, report)
    assert json.loads(reporter.generate(report))["findings"] == []


def test_legacy_string_api_keeps_whole_model_projection(monkeypatch):
    reporter = JSONReporter(mask_secrets=False)
    report = _report()
    expected = _previous_output(reporter, report)

    def forbidden(*_args, **_kwargs):
        pytest.fail("legacy generate must not opt into per-record projection")

    monkeypatch.setattr(reporter, "_iter_json", forbidden)
    assert reporter.generate(report) == expected


def test_no_whole_report_array_dump_and_records_are_projected_lazily(monkeypatch):
    report = _report(100)
    original_dump = Report.model_dump
    original_project = reporting._ARRAY_ADAPTERS["findings"].dump_python
    projected = []

    def checked_dump(self, *args, **kwargs):
        assert {"assets", "findings", "clusters", "correlations"} <= kwargs["exclude"]
        return original_dump(self, *args, **kwargs)

    def checked_project(values, **kwargs):
        assert len(values) == 1
        projected.append(values[0].id)
        return original_project(values, **kwargs)

    monkeypatch.setattr(Report, "model_dump", checked_dump)
    # Restore the original absence of an instance override. setattr's undo
    # leaves a bound method in __dict__ and disables later native projections.
    monkeypatch.setitem(vars(reporting._ARRAY_ADAPTERS["findings"]), "dump_python", checked_project)
    pieces = JSONReporter(mask_secrets=False).iter_generate(report)
    assert projected == []
    for piece in pieces:
        if piece == '"finding-0"':
            break
    assert projected == ["finding-0"]
    pieces.close()
    assert projected == ["finding-0"]


def test_large_unicode_and_escaped_fields_emit_bounded_pieces():
    report = _report()
    report.config["large"] = '汉字🙂\n\\"' * 10_000
    reporter = JSONReporter(mask_secrets=False)
    pieces = list(reporter.iter_generate(report))
    assert max(map(len, pieces)) <= 4096
    assert "".join(pieces) == _previous_output(reporter, report)


def test_declared_array_types_do_not_expose_subclass_extra_fields():
    class ExtendedFinding(Finding):
        private_extra: str = "PRIVATE_EXTRA_CANARY"

        @computed_field
        @property
        def private_computed(self) -> str:
            return "PRIVATE_COMPUTED_CANARY"

    class ExtendedAsset(JSAsset):
        private_extra: str = "PRIVATE_ASSET_CANARY"

    report = _report()
    report.findings[0] = ExtendedFinding(**report.findings[0].model_dump())
    report.assets[0] = ExtendedAsset(**report.assets[0].model_dump())
    reporter = JSONReporter(mask_secrets=False, include_raw=True)
    actual = reporter.generate(report)
    assert actual == _previous_output(reporter, report)
    assert "PRIVATE_" not in actual


def test_custom_report_serializer_keeps_compatibility_fallback():
    class CustomReport(Report):
        @model_serializer(mode="wrap")
        def serialized(self, handler):
            data = handler(self)
            data["custom"] = "fixture"
            return data

    report = CustomReport(id="custom")
    reporter = JSONReporter(mask_secrets=False)
    assert reporter.generate(report) == _previous_output(reporter, report)


@pytest.mark.parametrize("indent", [None, 2])
def test_custom_report_dump_retains_native_container_and_scalar_semantics(indent):
    class FalseList(list):
        def __bool__(self):
            return False

    class OddFloat(float):
        def __eq__(self, _other):
            return True

    class CustomReport(Report):
        def model_dump(self, *args, **kwargs):
            data = super().model_dump(*args, **kwargs)
            data["custom"] = {"array": FalseList([1, 2]), "number": OddFloat(1.5)}
            return data

    report = CustomReport(id="custom")
    reporter = JSONReporter(mask_secrets=False, indent=indent)
    assert "".join(reporter.iter_generate(report)) == _previous_output(reporter, report)


async def test_custom_reporter_generate_override_still_controls_write(tmp_path):
    class CustomReporter(JSONReporter):
        def generate(self, report):
            return "custom:" + super().generate(report)

    report = _report()
    reporter = CustomReporter(mask_secrets=False)
    path = await reporter.write(report, tmp_path / "custom.json")
    assert path.read_text(encoding="utf-8") == reporter.generate(report)


async def test_non_utf8_raw_off_and_raw_on_preserve_base64_contract(tmp_path):
    report = _report()
    report.assets[0].content = b"\xff\xfe\x80"
    path = tmp_path / "output.json"
    reporter = JSONReporter(mask_secrets=False)
    await reporter.write(report, path)
    before = path.read_bytes()
    assert before == _previous_output(reporter, report).encode()
    raw_reporter = JSONReporter(mask_secrets=False, include_raw=True)
    await raw_reporter.write(report, path)
    assert path.read_bytes() == _previous_output(raw_reporter, report).encode()
    assert json.loads(path.read_bytes())["assets"][0]["content"] == "//6A"
    assert report.assets[0].content == b"\xff\xfe\x80"
    assert not list(tmp_path.glob("*.tmp"))


async def test_record_projection_failure_preserves_previous_file(tmp_path, monkeypatch):
    path = tmp_path / "output.json"
    path.write_text("previous", encoding="utf-8")
    failure = ValueError("fixture serialization failure")

    def fail(*_args, **_kwargs):
        raise failure

    monkeypatch.setitem(vars(reporting._ARRAY_ADAPTERS["findings"]), "dump_python", fail)
    with pytest.raises(ValueError) as caught:
        await JSONReporter(mask_secrets=False).write(_report(), path)
    assert caught.value is failure
    assert path.read_text() == "previous"
    assert not list(tmp_path.glob("*.tmp"))
