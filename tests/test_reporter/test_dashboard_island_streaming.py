"""Exact dashboard island contracts across incremental encoding passes."""

import hashlib
import json
import weakref
from types import SimpleNamespace

import pytest

from bundleInspector.reporter import dashboard_reporter as dashboard
from bundleInspector.reporter import dashboard_viewmodel
from bundleInspector.reporter.dashboard_reporter import DashboardReporter
from bundleInspector.storage.models import Report
from tests.test_reporter.test_dashboard_reporter import _MODEL_MARKER, _REPORT_MARKER, _island
from tests.test_reporter.test_renderer_streaming import _report


@pytest.mark.parametrize("masked,recordwise", [(False, False), (True, False), (True, True)])
def test_fused_model_measurement_matches_independent_snapshot_passes(monkeypatch, masked, recordwise):
    report = _report(8)
    report.config["unicode_boundary"] = "한글</script>\ud800" * 500
    reporter = DashboardReporter(mask_secrets=masked, recordwise_redaction=recordwise)
    fused = reporter.generate(report)
    original = dashboard._finalize_view_model

    def independent(*args, **kwargs):
        assert "bind_projection" not in kwargs
        return original(*args, **kwargs)

    # A custom finalizer takes the ordinary measurement + independent hash
    # path. It must yield exactly the same serialized sizes, bindings and body.
    monkeypatch.setattr(dashboard, "_finalize_view_model", independent)
    assert reporter.generate(report) == fused


def test_native_islands_and_size_passes_avoid_whole_json_and_report_projection(monkeypatch):
    report = _report(2)
    report.config["unicode_boundary"] = ("한글☃</script>\\\n\ud800" * 1300)
    report.findings[0].title = "<long title>한글" * 1600
    reporter = DashboardReporter(mask_secrets=False, locale="ko")
    expected = reporter.generate(report)
    original_dump = Report.model_dump

    def projected_dump(self, *args, **kwargs):
        assert set(dashboard._ARRAY_ADAPTERS).issubset(kwargs.get("exclude", set()))
        return original_dump(self, *args, **kwargs)

    def forbidden(*_args, **_kwargs):
        pytest.fail("native dashboard must not allocate complete JSON island strings")

    monkeypatch.setattr(Report, "model_dump", projected_dump)
    monkeypatch.setattr(dashboard, "json", SimpleNamespace(dumps=forbidden))
    monkeypatch.setattr(dashboard_viewmodel, "json", SimpleNamespace(loads=json.loads, dumps=forbidden))
    for name in ("_json_text", "_serialize_view_model", "_append_binding", "_snapshot_source"):
        monkeypatch.setattr(dashboard, name, forbidden)

    pieces = list(reporter.iter_generate(report))
    assert max(map(len, pieces)) <= 4096
    actual = "".join(pieces)
    assert actual == expected
    report_json = _island(actual, _REPORT_MARKER)
    model_json = _island(actual, _MODEL_MARKER)
    assert "<" not in report_json and "<" not in model_json
    assert "\ud800" not in actual
    report_data, model = json.loads(report_json), json.loads(model_json)
    assert report_data["dashboard_binding"] == model["dashboard_binding"]
    assert model["size"]["report_json_bytes"] == len(report_json.encode())
    assert model["size"]["view_model_json_bytes"] == len(model_json.encode())
    assert model["size"]["embedded_json_bytes"] == len((report_json + model_json).encode())
    for text, key in ((report_json, "report_revision"), (model_json, "projection_revision")):
        snapshot = text[:text.rfind(', "dashboard_binding": ')] + "}"
        assert report_data["dashboard_binding"][key] == (
            "sha256-" + hashlib.sha256(snapshot.encode()).hexdigest()
        )


def test_repeatable_report_passes_release_each_projected_record_and_close(monkeypatch):
    report = _report(18)
    reporter = DashboardReporter(mask_secrets=False)
    adapter = dashboard._ARRAY_ADAPTERS["findings"]
    original = adapter.dump_python
    references = []

    class TrackedDict(dict):
        pass

    def project(*args, **kwargs):
        assert all(reference() is None for reference in references)
        value = TrackedDict(original(*args, **kwargs)[0])
        references.append(weakref.ref(value))
        return [value]

    monkeypatch.setitem(vars(adapter), "dump_python", project)
    chunks = reporter.iter_generate(report)
    assert references == []
    for chunk in chunks:
        if chunk == "<!DOCTYPE html>\n":
            break
    # Size and revision share one recordwise preparation pass before output.
    assert len(references) == len(report.findings)
    chunks.close()
    assert all(reference() is None for reference in references)


def test_custom_report_dump_is_called_once_and_keeps_its_complete_projection():
    calls = []

    class FalseList(list):
        def __bool__(self):
            return False

    class OddFloat(float):
        def __eq__(self, other):
            return True

        def __ne__(self, other):
            return False

    class CustomReport(Report):
        def model_dump(self, *args, **kwargs):
            calls.append(kwargs)
            value = super().model_dump(*args, **kwargs)
            value["custom_projection"] = {
                "label": "custom </script> 한글", "items": FalseList([1, 2]), "number": OddFloat(1.5),
            }
            return value

    report = CustomReport(id="custom-report", job_id="custom-job")
    text = "".join(DashboardReporter(mask_secrets=False).iter_generate(report))
    assert len(calls) == 1
    assert calls[0]["exclude"] == {"assets": {"__all__": {"content", "sourcemap_content"}}}
    report_json, view_json = _island(text, _REPORT_MARKER), _island(text, _MODEL_MARKER)
    data, view_model = json.loads(report_json), json.loads(view_json)
    assert data["custom_projection"] == {
        "label": "custom </script> 한글", "items": [1, 2], "number": 1.5,
    }
    assert data["dashboard_binding"] == view_model["dashboard_binding"]
    assert view_model["size"]["report_json_bytes"] == len(report_json.encode())
    assert view_model["size"]["view_model_json_bytes"] == len(view_json.encode())
    for snapshot, revision in (
        (report_json, "report_revision"), (view_json, "projection_revision"),
    ):
        snapshot = snapshot[:snapshot.rfind(', "dashboard_binding": ')] + "}"
        assert data["dashboard_binding"][revision] == (
            "sha256-" + hashlib.sha256(snapshot.encode()).hexdigest()
        )


@pytest.mark.parametrize("failure", ["encoding", "revision"])
async def test_failure_during_final_island_encoding_keeps_previous_output(tmp_path, monkeypatch, failure):
    report = _report(2)
    reporter = DashboardReporter()
    output = tmp_path / "dashboard.html"
    output.write_bytes(b"previous dashboard")
    original = dashboard._iter_bound_snapshot

    def fail_after_fragment(*args, **kwargs):
        if failure == "revision":
            args[0]["errors"].append("late projection mutation")
            yield from original(*args, **kwargs)
            return
        source = original(*args, **kwargs)
        yield next(source)
        source.close()
        raise ValueError("late island failure")

    monkeypatch.setattr(dashboard, "_iter_bound_snapshot", fail_after_fragment)
    error = ValueError if failure == "encoding" else RuntimeError
    message = "late island failure" if failure == "encoding" else "snapshot changed"
    with pytest.raises(error, match=message):
        await reporter.write(report, output)
    assert output.read_bytes() == b"previous dashboard"
    assert list(tmp_path.iterdir()) == [output]
