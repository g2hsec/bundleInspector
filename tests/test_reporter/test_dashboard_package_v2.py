from __future__ import annotations

import hashlib
import inspect
import json
from collections.abc import Mapping

import pytest

from bundleInspector.reporter.dashboard_package import (
    MAX_DASHBOARD_CACHE_BYTES_V2,
    MAX_DASHBOARD_CACHE_PAGES_V2,
    MAX_DASHBOARD_PAGE_RECORDS_V2,
    MAX_DASHBOARD_SHELL_BYTES_V2,
    BoundedDashboardPackageReaderV2,
    DashboardPackageErrorV2,
    DashboardPackageFailureCodeV2,
    render_dashboard_package_shell_v2,
)
from bundleInspector.storage.report_package import (
    MAX_REPORT_CHUNK_RECORDS,
    REPORT_CHUNK_SCHEMA_REVISION,
    REPORT_MANIFEST_SCHEMA_REVISION,
    ReportChunkDescriptorV2,
    ReportChunkPageV2,
    ReportManifestV2,
    ReportPackageRecordCountsV2,
    ReportPackageSummaryV2,
)

_NONCE = "1" * 64
_OTHER_NONCE = "2" * 64
_RAW_CANARY = "CANARY_RAW_FINDING_DO_NOT_EMBED"


def _descriptor(
    kind: str,
    ordinal_start: int,
    ordinal_end: int,
    *,
    byte_length: int = 256,
) -> ReportChunkDescriptorV2:
    digest_input = f"{kind}:{ordinal_start}:{ordinal_end}".encode()
    return ReportChunkDescriptorV2(
        kind=kind,
        ordinal_start=ordinal_start,
        ordinal_end=ordinal_end,
        record_count=ordinal_end - ordinal_start,
        byte_length=byte_length,
        sha256=hashlib.sha256(digest_input).hexdigest(),
        schema_revision=REPORT_CHUNK_SCHEMA_REVISION,
        commit_nonce=_NONCE,
    )


def _manifest(
    *,
    finding_page_count: int = 3,
    finding_records_per_page: int = 1,
    finding_page_bytes: int = 2 * 1024 * 1024,
) -> ReportManifestV2:
    descriptors = [_descriptor("metadata", 0, 1, byte_length=128)]
    ordinal = 0
    for _ in range(finding_page_count):
        descriptors.append(
            _descriptor(
                "findings",
                ordinal,
                ordinal + finding_records_per_page,
                byte_length=finding_page_bytes,
            )
        )
        ordinal += finding_records_per_page
    total_bytes = sum(descriptor.byte_length for descriptor in descriptors)
    return ReportManifestV2(
        schema_revision=REPORT_MANIFEST_SCHEMA_REVISION,
        job_id="job-v2",
        report_id="report-v2",
        generation_sequence=7,
        commit_nonce=_NONCE,
        logical_byte_length=total_bytes,
        logical_sha256="a" * 64,
        total_chunk_bytes=total_bytes,
        summary=ReportPackageSummaryV2(
            total_js_files=2,
            total_findings=ordinal,
            findings_by_severity={"high": ordinal},
            findings_by_category={"secret": ordinal},
            findings_by_tier={"confirmed": ordinal},
            total_correlations=0,
            total_clusters=0,
        ),
        record_counts=ReportPackageRecordCountsV2(
            metadata=1,
            assets=0,
            findings=ordinal,
            correlations=0,
            clusters=0,
        ),
        chunks=tuple(descriptors),
    )


class _PageSource:
    def __init__(
        self,
        manifest: ReportManifestV2,
        *,
        failure: Exception | None = None,
        wrong_page: bool = False,
    ) -> None:
        self.manifest = manifest
        self.failure = failure
        self.wrong_page = wrong_page
        self.calls: list[ReportChunkDescriptorV2] = []

    def read_page(self, descriptor: ReportChunkDescriptorV2) -> ReportChunkPageV2:
        self.calls.append(descriptor)
        if self.failure is not None:
            raise self.failure
        kind = "assets" if self.wrong_page else descriptor.kind
        records = tuple(
            {
                "ordinal": ordinal,
                "value": _RAW_CANARY if descriptor.kind == "findings" else "metadata",
            }
            for ordinal in range(descriptor.ordinal_start, descriptor.ordinal_end)
        )
        return ReportChunkPageV2(
            kind=kind,
            ordinal_start=descriptor.ordinal_start,
            ordinal_end=descriptor.ordinal_end,
            record_count=descriptor.record_count,
            schema_revision=descriptor.schema_revision,
            commit_nonce=_NONCE,
            records=records,
        )


def _embedded_manifest(shell: str) -> dict[str, object]:
    marker = '<script id="bundleinspector-manifest-v2" type="application/json">'
    payload = shell.split(marker, 1)[1].split("</script>", 1)[0]
    decoded = json.loads(payload)
    assert isinstance(decoded, dict)
    return decoded


def test_shell_is_bounded_and_contains_only_closed_manifest_descriptors() -> None:
    manifest = _manifest()

    shell = render_dashboard_package_shell_v2(manifest)
    embedded = _embedded_manifest(shell)

    assert len(shell.encode()) <= MAX_DASHBOARD_SHELL_BYTES_V2
    assert _RAW_CANARY not in shell
    assert "findings\":[" not in shell
    assert (
        '<section id="status" role="status" aria-live="polite">'
        "Validating report package</section>"
    ) in shell
    assert shell.count('<section id="status"') == 1
    assert MAX_DASHBOARD_PAGE_RECORDS_V2 == MAX_REPORT_CHUNK_RECORDS
    assert "records" not in embedded
    assert set(embedded) == {
        "schema_revision",
        "job_id",
        "report_id",
        "generation_sequence",
        "commit_nonce",
        "logical_byte_length",
        "logical_sha256",
        "total_chunk_bytes",
        "summary",
        "record_counts",
        "chunks",
    }
    chunks = embedded["chunks"]
    assert isinstance(chunks, list)
    assert all(
        set(chunk) == {
            "kind",
            "ordinal_start",
            "ordinal_end",
            "record_count",
            "byte_length",
            "sha256",
            "schema_revision",
            "commit_nonce",
        }
        for chunk in chunks
        if isinstance(chunk, dict)
    )
    assert "chunk_id" not in shell
    assert 'new URL("chunks/" + chunkName(descriptor)' in shell
    assert '.padStart(16, "0")' in shell
    assert 'redirect: "error"' in shell
    assert "await sha256(payload) !== descriptor.sha256" in shell
    assert 'TextDecoder("utf-8", { fatal: true })' in shell
    assert "location.protocol !== \"https:\"" in shell
    assert "frame-ancestors" not in shell
    assert tuple(inspect.signature(render_dashboard_package_shell_v2).parameters) == (
        "manifest",
    )


def test_shell_has_bounded_search_and_logical_pagination_contract() -> None:
    shell = render_dashboard_package_shell_v2(
        _manifest(finding_page_count=2, finding_records_per_page=100)
    )

    for element_id in (
        "finding-search",
        "search-clear",
        "findings-previous",
        "findings-next",
        "findings-page",
        "finding-count",
        "records",
    ):
        assert shell.count(f'id="{element_id}"') == 1

    assert "var UI_PAGE_RECORDS = 50;" in shell
    assert 'descriptorIndex.get(kind + ":" + String(ordinalStart))' in shell
    assert "while (low <= high)" in shell
    assert "searchable.toLowerCase().indexOf(query)" in shell
    assert "operationSequence" in shell
    assert "token !== operationSequence" in shell
    assert 'getElementById("records").setAttribute("aria-busy", "true")' in shell
    assert 'records.setAttribute("aria-busy", "false")' in shell
    assert "records.dataset.page = String(page)" in shell
    assert "findingCount.dataset.count = String(count)" in shell
    assert 'showUiPage(null, "", 1)' in shell
    assert 'getElementById("findings-previous")' in shell
    assert 'getElementById("findings-next")' in shell
    assert 'getElementById("findings-page")' in shell
    assert 'button.textContent = "Findings page "' not in shell

    initialization = shell.split("async function initialize()", 1)[1]
    assert initialization.index("commitRecords(loaded.encodedRecords") < (
        initialization.index("settleOperation(token)")
    )
    assert MAX_DASHBOARD_CACHE_PAGES_V2 == 2
    assert MAX_DASHBOARD_CACHE_BYTES_V2 == 16 * 1024 * 1024


def test_reader_loads_one_declared_page_at_a_time_and_has_fixed_cache_bounds() -> None:
    manifest = _manifest()
    source = _PageSource(manifest)
    reader = BoundedDashboardPackageReaderV2(source)

    first = reader.read_page("findings", 0)
    assert len(source.calls) == 1
    assert first.records[0]["value"] == _RAW_CANARY
    assert isinstance(first.records[0], Mapping)
    with pytest.raises(TypeError):
        first.records[0]["value"] = "mutated"  # type: ignore[index]

    assert reader.read_page("findings", 0) is first
    assert len(source.calls) == 1
    reader.read_page("findings", 1)
    reader.read_page("findings", 2)

    cache = reader.cache_info()
    assert len(source.calls) == 3
    assert cache.page_count <= MAX_DASHBOARD_CACHE_PAGES_V2
    assert cache.encoded_byte_length <= MAX_DASHBOARD_CACHE_BYTES_V2
    assert all("path" not in descriptor.model_dump() for descriptor in reader.descriptors())


@pytest.mark.parametrize(
    ("source", "expected_code"),
    [
        (
            lambda manifest: _PageSource(
                manifest,
                failure=OSError("CANARY C:\\private\\package\\chunk.json"),
            ),
            DashboardPackageFailureCodeV2.PAGE_UNAVAILABLE,
        ),
        (
            lambda manifest: _PageSource(manifest, wrong_page=True),
            DashboardPackageFailureCodeV2.PAGE_INVALID,
        ),
    ],
)
def test_reader_tamper_and_source_errors_fail_closed_without_leaking(
    source: object,
    expected_code: DashboardPackageFailureCodeV2,
) -> None:
    manifest = _manifest(finding_page_count=1)
    reader = BoundedDashboardPackageReaderV2(source(manifest))  # type: ignore[operator]

    with pytest.raises(DashboardPackageErrorV2) as raised:
        reader.read_page("findings", 0)

    assert raised.value.code is expected_code
    rendered = f"{raised.value!s} {raised.value!r}"
    assert "CANARY" not in rendered
    assert "private" not in rendered
    assert "chunk.json" not in rendered


def test_reader_rejects_undeclared_and_closed_requests() -> None:
    manifest = _manifest(finding_page_count=1)
    source = _PageSource(manifest)
    reader = BoundedDashboardPackageReaderV2(source)

    with pytest.raises(DashboardPackageErrorV2) as undeclared:
        reader.read_page("findings", 99)
    assert undeclared.value.code is DashboardPackageFailureCodeV2.DESCRIPTOR_UNDECLARED
    assert source.calls == []

    reader.close()
    with pytest.raises(DashboardPackageErrorV2) as closed:
        reader.read_page("findings", 0)
    assert closed.value.code is DashboardPackageFailureCodeV2.READER_CLOSED


def test_shell_and_reader_reject_non_contract_inputs() -> None:
    manifest = _manifest(finding_page_count=1)
    with pytest.raises(DashboardPackageErrorV2) as shell_error:
        render_dashboard_package_shell_v2(manifest.model_dump())  # type: ignore[arg-type]
    assert shell_error.value.code is DashboardPackageFailureCodeV2.MANIFEST_INVALID

    class _RawAuthority:
        def __init__(self) -> None:
            self.manifest = manifest.model_dump()

        def read_page(self, _descriptor: object) -> object:
            return {"raw_report": _RAW_CANARY}

    with pytest.raises(DashboardPackageErrorV2) as reader_error:
        BoundedDashboardPackageReaderV2(_RawAuthority())  # type: ignore[arg-type]
    assert reader_error.value.code is DashboardPackageFailureCodeV2.MANIFEST_INVALID
    assert _RAW_CANARY not in str(reader_error.value)
