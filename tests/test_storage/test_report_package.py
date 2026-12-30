"""Bounded package records preserve native wire data and immutable generations."""

import json
import os

import pytest

from bundleInspector.reporter.streaming import ProjectedArray, iter_json_chunks
from bundleInspector.storage import report_package as package


def _projection(records=5):
    return {
        "job_id": "package-job",
        "assets": ProjectedArray([{"id": "asset-a", "size": 0}], lambda value: value),
        "id": "package-report",
        "findings": ProjectedArray(
            [{"id": str(index), "value": "masked-한글-😀-\\-\"", "nested": {"z": 1, "a": [False, 1.0]}}
             for index in range(records)],
            lambda value: value,
        ),
        "summary": {"total_findings": records},
        "correlations": ProjectedArray([], lambda value: value),
        "clusters": ProjectedArray([{"ids": ["0", "0"]}], lambda value: value),
        "_redaction_profile_version": 2,
        "source_redaction_authority": {"version": 2, "value": "sealed"},
    }


def _wire(projection):
    return b"".join(part.encode("ascii") for part in iter_json_chunks(projection, indent=2))


def _prepare(path, projection=None, *, nonce="a" * 64, maximum=4 * 1024 * 1024):
    projection = _projection() if projection is None else projection
    return package.prepare_report_package_v2(
        projection, job_path=path, job_id="package-job", report_id="package-report",
        sequence=7, commit_nonce=nonce, logical_size_bytes=len(_wire(projection)),
        max_total_bytes=maximum,
    )


def _open(path, prepared):
    return package.open_report_package_v2(
        prepared.manifest_payload, job_path=path, job_id="package-job",
        report_id="package-report", sequence=7, commit_nonce=prepared.manifest.commit_nonce,
    )


def _root(path, prepared):
    return path / "report-packages" / prepared.manifest.commit_nonce


def _page(path, prepared, kind="findings"):
    descriptor = next(item for item in prepared.manifest.chunks if item.kind == kind)
    return _root(path, prepared) / package._page_name(descriptor)


def test_pages_roundtrip_exact_wire_order_occurrences_and_restart(tmp_path, monkeypatch):
    monkeypatch.setattr(package, "TARGET_REPORT_CHUNK_BYTES", 800)
    projection = _projection(9)
    expected = _wire(projection)
    prepared = _prepare(tmp_path, projection)
    assert package.is_report_package_payload(prepared.manifest_payload)
    reader = _open(tmp_path, prepared)
    assert reader.reconstruct_payload(max_bytes=len(expected)) == expected
    assert tuple(reader.metadata()) == tuple(name for name in projection if name not in package._ARRAY_KINDS)
    assert reader.metadata()["source_redaction_authority"] == {"version": 2, "value": "sealed"}
    assert list(reader.iter_records("clusters")) == [{"ids": ["0", "0"]}]
    assert [record["id"] for record in reader.iter_records("findings")] == list(map(str, range(9)))
    finding_pages = [item for item in reader.manifest.chunks if item.kind == "findings"]
    assert len(finding_pages) > 1
    assert finding_pages[0].ordinal_start == 0 and finding_pages[-1].ordinal_end == 9
    reader.validate_pages()
    assert not package.is_report_package_payload(expected)


def test_materialization_cap_precedes_any_page_read(tmp_path, monkeypatch):
    prepared = _prepare(tmp_path)
    reader = _open(tmp_path, prepared)

    def forbidden(*_args, **_kwargs):
        raise AssertionError("materialization cap must reject before page read")

    monkeypatch.setattr(package.AuthenticatedReportPackageV2, "_read_page", forbidden)
    with pytest.raises(package.ReportPackageLimitError, match="materialization"):
        reader.reconstruct_payload(reader.manifest.logical_size_bytes - 1)


def test_each_iterator_page_is_authenticated_before_records_are_yielded(tmp_path, monkeypatch):
    monkeypatch.setattr(package, "MAX_REPORT_CHUNK_RECORDS", 2)
    prepared = _prepare(tmp_path, _projection(5))
    reader = _open(tmp_path, prepared)
    pages = [item for item in reader.manifest.chunks if item.kind == "findings"]
    second = _root(tmp_path, prepared) / package._page_name(pages[1])
    data = second.read_bytes()
    second.write_bytes(data.replace(b'"id":"2"', b'"id":"x"'))
    records = reader.iter_records("findings")
    assert next(records)["id"] == "0"
    assert next(records)["id"] == "1"
    with pytest.raises(package.ReportPackageIntegrityError, match="digest"):
        next(records)


@pytest.mark.parametrize("change", ["extra", "duplicate", "wrong-order", "wrong-nonce", "noninteger", "gap"])
def test_closed_manifest_rejects_malformed_descriptors(tmp_path, change):
    prepared = _prepare(tmp_path)
    value = json.loads(prepared.manifest_payload)
    if change == "extra":
        value["extra"] = 1
    elif change == "duplicate":
        payload = prepared.manifest_payload[:-1] + b',"sequence":7}'
    elif change == "wrong-order":
        marker = value.pop("_report_package")
        value["_report_package"] = marker
    elif change == "wrong-nonce":
        value["chunks"][0]["commit_nonce"] = "b" * 64
    elif change == "noninteger":
        value["sequence"] = True
    elif change == "gap":
        value["chunks"][0]["ordinal_start"] = 1
        value["chunks"][0]["ordinal_end"] = 2
    if change != "duplicate":
        payload = json.dumps(value, separators=(",", ":"), ensure_ascii=True).encode("ascii")
    with pytest.raises(package.ReportPackageIntegrityError):
        package.open_report_package_v2(
            payload, job_path=tmp_path, job_id="package-job", report_id="package-report",
            sequence=7, commit_nonce="a" * 64,
        )


@pytest.mark.parametrize("change", ["append", "replace", "missing", "manifest", "directory"])
def test_reader_rejects_file_and_generation_changes(tmp_path, change):
    prepared = _prepare(tmp_path)
    reader = _open(tmp_path, prepared)
    page = _page(tmp_path, prepared)
    if change == "append":
        with page.open("ab") as handle:
            handle.write(b" ")
    elif change == "replace":
        replacement = tmp_path / "replacement.json"
        replacement.write_bytes(page.read_bytes())
        os.replace(replacement, page)
    elif change == "missing":
        page.unlink()
    elif change == "manifest":
        (_root(tmp_path, prepared) / "manifest.json").write_bytes(b"{}")
    else:
        root = _root(tmp_path, prepared)
        root.rename(tmp_path / "former-generation")
        root.mkdir()
    with pytest.raises(package.ReportPackageIntegrityError):
        list(reader.iter_records("findings"))


def test_newonly_generation_and_cleanup_preserve_existing_generation(tmp_path):
    previous = _prepare(tmp_path)
    expected = previous.manifest_payload
    with pytest.raises(FileExistsError):
        _prepare(tmp_path)
    candidate = _prepare(tmp_path, nonce="b" * 64)
    candidate.cleanup_uncommitted()
    assert not _root(tmp_path, candidate).exists()
    assert (_root(tmp_path, previous) / "manifest.json").read_bytes() == expected
    _open(tmp_path, previous).validate_pages()


def test_retained_quota_counts_orphan_files_and_cleans_new_failure(tmp_path):
    baseline = _prepare(tmp_path)
    required = sum(path.stat().st_size for path in _root(tmp_path, baseline).iterdir())
    baseline.cleanup_uncommitted()
    orphan = tmp_path / "report-packages" / ("c" * 64)
    orphan.mkdir()
    orphan_file = orphan / "findings-0000000000000000-0000000000000001.json"
    orphan_file.write_bytes(b"x" * 101)
    with pytest.raises(package.ReportPackageLimitError, match="quota"):
        _prepare(tmp_path, nonce="b" * 64, maximum=required + 100)
    assert orphan_file.read_bytes() == b"x" * 101
    assert not (tmp_path / "report-packages" / ("b" * 64)).exists()
    accepted = _prepare(tmp_path, nonce="d" * 64, maximum=package.MAX_RETAINED_PACKAGE_BYTES)
    accepted.validate_pages()


@pytest.mark.parametrize("kind", ["unknown", "hardlink"])
def test_retained_inventory_rejects_unknown_or_linked_entries(tmp_path, kind):
    previous = _prepare(tmp_path)
    if kind == "unknown":
        (_root(tmp_path, previous) / "unknown.txt").write_bytes(b"x")
    else:
        os.link(_page(tmp_path, previous), tmp_path / "page-alias.json")
    with pytest.raises((package.ReportPackageIntegrityError, OSError)):
        _prepare(tmp_path, nonce="b" * 64)
    assert not (tmp_path / "report-packages" / ("b" * 64)).exists()


@pytest.mark.parametrize("target", ["metadata", "record"])
def test_oversized_scalar_is_incrementally_rejected_without_residue(tmp_path, monkeypatch, target):
    monkeypatch.setattr(package, "MAX_REPORT_CHUNK_BYTES", 1024)
    projection = _projection(1)
    if target == "metadata":
        projection["extra"] = "😀" * 1000
    else:
        projection["findings"] = ProjectedArray([{"value": "😀" * 1000}], lambda value: value)
    with pytest.raises(package.ReportPackageLimitError):
        _prepare(tmp_path, projection)
    assert not list((tmp_path / "report-packages").iterdir())


def test_projection_exception_cleans_only_current_generation(tmp_path):
    previous = _prepare(tmp_path)
    failure = RuntimeError("projection failed")

    def project(_value):
        raise failure

    projection = _projection(1)
    # The declared logical count comes from the already completed V1 size pass.
    projection["findings"] = ProjectedArray([object()], project)
    with pytest.raises(RuntimeError) as caught:
        package.prepare_report_package_v2(
            projection, job_path=tmp_path, job_id="package-job", report_id="package-report",
            sequence=7, commit_nonce="b" * 64, logical_size_bytes=2000, max_total_bytes=2**20,
        )
    assert caught.value is failure
    assert not (tmp_path / "report-packages" / ("b" * 64)).exists()
    _open(tmp_path, previous).validate_pages()


@pytest.mark.parametrize("failed_operation", ["fstat", "fdopen"])
def test_new_file_descriptor_is_closed_when_adoption_fails(tmp_path, monkeypatch, failed_operation):
    pins = ((tmp_path, package._directory_identity(tmp_path)),)
    captured = []
    native_open = os.open
    native_fstat = os.fstat

    def opened(*args, **kwargs):
        descriptor = native_open(*args, **kwargs)
        captured.append(descriptor)
        return descriptor

    native_operation = getattr(os, failed_operation)

    def fail(descriptor, *args, **kwargs):
        # The module is shared with the test process: only the new file fails.
        if descriptor not in captured:
            return native_operation(descriptor, *args, **kwargs)
        raise OSError("adoption failure")

    monkeypatch.setattr(package.os, "open", opened)
    monkeypatch.setattr(package.os, failed_operation, fail)
    with pytest.raises(OSError, match="adoption failure"):
        package._write_new(tmp_path / "new.json", (b"{}",), pins, [])
    assert len(captured) == 1
    with pytest.raises(OSError):
        native_fstat(captured[0])


def test_marker_classifier_copies_only_bounded_prefix():
    class GuardedBytes(bytes):
        def __getitem__(self, key):
            assert isinstance(key, slice) and key.start is None and key.stop == 256
            return super().__getitem__(key)

    assert package.is_report_package_payload(GuardedBytes(b'{"_report_package":"future"}'))
    assert not package.is_report_package_payload(GuardedBytes(b'{"id":"legacy"}' + b" " * 1024))


def test_manifest_reads_are_constant_per_iteration_not_per_page(tmp_path, monkeypatch):
    monkeypatch.setattr(package, "MAX_REPORT_CHUNK_RECORDS", 1)
    prepared = _prepare(tmp_path, _projection(20))
    reader = _open(tmp_path, prepared)
    native_read = package._read_file
    manifest_reads = []

    def observed(path, *args, **kwargs):
        if path.name == "manifest.json":
            manifest_reads.append(path)
        return native_read(path, *args, **kwargs)

    monkeypatch.setattr(package, "_read_file", observed)
    assert len(list(reader.iter_records("findings"))) == 20
    assert len(manifest_reads) == 2
    manifest_reads.clear()
    reader.validate_pages()
    assert len(manifest_reads) == 3
