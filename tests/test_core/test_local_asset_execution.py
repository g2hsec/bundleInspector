from types import SimpleNamespace

import pytest

from bundleInspector.core import local_asset_execution as execution
from bundleInspector.storage.atomic import UnsafePathError
from bundleInspector.storage.models import Evidence, Finding, JSAsset, PipelineCheckpoint


def _asset(key="asset"):
    return JSAsset(
        id=key,
        url=f"file:///{key}.js",
        content=b"const n=1;",
        content_hash="a" * 64,
        parse_errors=["normalization diagnostic"],
    )


def _worker(monkeypatch, *, success=True, storage_error=None, analyze=None):
    parsed = SimpleNamespace(
        success=success,
        ast={"type": "Program", "body": []},
        errors=["duplicate", "duplicate"],
        parser_used="fixture",
    )
    ir = SimpleNamespace(partial=False, errors=[])
    called = []

    def analyze_ir(ir, context, **_kwargs):
        called.append("analyze")
        if analyze:
            return analyze(ir, context)
        return []

    class Store:
        async def store_ast(self, ast, content_hash):
            assert ast is parsed.ast
            called.append("store")
            if storage_error:
                raise storage_error
            return "b" * 16

    monkeypatch.setattr(
        execution,
        "_analyzer",
        SimpleNamespace(
            parser=SimpleNamespace(parse=lambda *_args, **_kwargs: parsed),
            ir_builder=SimpleNamespace(build=lambda *_args: ir),
            analyze_prebuilt_ir=analyze_ir,
        ),
    )
    monkeypatch.setattr(execution, "_artifacts", Store())
    return execution.analyze_local_asset_task((0, _asset(), None, None)), called


def test_worker_preserves_existing_and_duplicate_parser_diagnostics(monkeypatch):
    result, called = _worker(monkeypatch)
    assert result.parse_errors == ["normalization diagnostic", "duplicate", "duplicate"]
    assert result.degraded_parse_count == 3
    assert result.analyzed and result.ast_persisted
    assert called == ["store", "analyze"]


def test_parse_failure_never_claims_analysis_or_persistence(monkeypatch):
    result, called = _worker(monkeypatch, success=False)
    assert result.failure_code == "parse_failed"
    assert not result.analyzed and not result.ast_persisted and not result.parse_success
    assert called == []


def test_recoverable_storage_failure_keeps_analysis_but_no_ast_receipt(monkeypatch):
    result, called = _worker(monkeypatch, storage_error=OSError("private path"))
    assert result.analyzed and result.parse_success
    assert not result.ast_persisted and result.ast_hash is None
    assert result.failure_code == "ast_persistence_failed"
    assert "private" not in repr(result)
    assert called == ["store", "analyze"]


def test_storage_integrity_failure_is_fatal_before_analysis(monkeypatch):
    result, called = _worker(monkeypatch, storage_error=UnsafePathError("private path"))
    assert result.fatal_storage_error and not result.analyzed
    assert called == ["store"]


def test_optional_oversized_ast_keeps_the_analysis_without_a_cache_receipt(monkeypatch):
    from bundleInspector.core.source_limits import AstStorageLimit

    result, called = _worker(monkeypatch, storage_error=AstStorageLimit())
    assert result.analyzed and result.parse_success and result.ast_skipped_large
    assert result.ast_hash is None and not result.ast_persisted and result.failure_code is None
    assert called == ["store", "analyze"]


def test_late_ir_and_virtual_errors_are_preserved(monkeypatch):
    def analyze(ir, context):
        ir.partial = True
        ir.errors.append("late IR limit")
        context.metadata["analysis_incomplete"] = [
            {"component": "virtual_source_ir", "reason": "partial"},
        ]
        return []

    result, _ = _worker(monkeypatch, analyze=analyze)
    assert result.analysis_errors_added
    assert "late IR limit" in result.parse_errors
    assert any("virtual source analysis incomplete" in error for error in result.parse_errors)


@pytest.mark.parametrize("success,error", [
    (True, None), (False, None), (True, OSError("fixture")),
    (True, UnsafePathError("fixture")),
])
def test_reusable_builder_does_not_retain_last_ir(monkeypatch, success, error):
    _worker(monkeypatch, success=success, storage_error=error)
    assert execution._analyzer.ir_builder._current_ir is None


@pytest.mark.parametrize("error", [ValueError("private-source"), UnsafePathError("private-source")])
def test_reference_read_failure_never_parses_or_claims_ast(monkeypatch, error):
    import hashlib

    from bundleInspector.storage.source_reference import SourceReference

    asset = _asset()
    asset.size = len(asset.content)
    asset.content_hash = hashlib.sha256(asset.content).hexdigest()
    reference = SourceReference.from_asset(asset)
    asset.content = b""

    class Store:
        async def get_js_exact(self, *_args):
            raise error

    monkeypatch.setattr(execution, "_analyzer", None)
    monkeypatch.setattr(execution, "_artifacts", Store())
    result = execution.analyze_local_asset_task((0, asset, None, None, reference))
    assert not result.parse_success and not result.analyzed and not result.ast_persisted
    assert result.fatal_storage_error == isinstance(error, UnsafePathError)
    if not result.fatal_storage_error:
        assert result.failure_code == "asset_source_unavailable"
    assert "private-source" not in repr(result)


@pytest.mark.parametrize("error", [
    OSError("private-map"), UnsafePathError("private-map"), MemoryError("private-map"),
])
def test_map_reference_load_failure_releases_ir_and_preserves_fatal_error(monkeypatch, error):
    from bundleInspector.storage.sourcemap_reference import (
        ParsedSourceMapReference,
        SourceMapReference,
    )

    reference = ParsedSourceMapReference(
        SourceMapReference("asset", "a" * 64, "b" * 64, 1), None, False,
    )
    builder = SimpleNamespace(_current_ir="old-IR")
    monkeypatch.setattr(execution, "_analyzer", SimpleNamespace(ir_builder=builder))
    monkeypatch.setattr(execution, "_artifacts", object())

    async def fail(*_args):
        raise error

    monkeypatch.setattr(ParsedSourceMapReference, "load", fail)
    if isinstance(error, MemoryError):
        with pytest.raises(MemoryError) as raised:
            execution.analyze_local_asset_task((0, _asset(), None, reference))
        assert raised.value is error
    else:
        result = execution.analyze_local_asset_task((0, _asset(), None, reference))
        assert not result.parse_success and not result.analyzed and not result.ast_persisted
        assert result.fatal_storage_error == isinstance(error, UnsafePathError)
        if not result.fatal_storage_error:
            assert result.failure_code == "asset_sourcemap_unavailable"
        assert "private-map" not in repr(result)
    assert builder._current_ir is None


def _finding(key):
    return Finding(
        id=key,
        rule_id="fixture",
        category="endpoint",
        severity="info",
        confidence="high",
        title="Fixture",
        extracted_value=f"/{key}",
        evidence=Evidence(file_url=f"file:///{key}.js", file_hash="a" * 64, line=1),
    )


def test_checkpoint_finding_ownership_survives_asset_reordering():
    assets = [_asset("a"), _asset("b")]
    findings = [_finding("a"), _finding("b")]
    snapshot = PipelineCheckpoint(
        job_id="job",
        stage="normalize",
        findings=findings,
        stage_state={
            execution._GROUPS_KEY: {"b": 1, "a": 1},
            execution._ORDER_KEY: ["a", "b"],
            "analyze_complete_assets": ["b", "a"],
        },
    )
    groups, completed = execution._restore_groups(list(reversed(assets)), snapshot)
    assert groups["a"][0] is findings[0] and groups["b"][0] is findings[1]
    assert completed == {"a", "b"}


@pytest.mark.parametrize("order", [None, [], ["a", "a"], ["b", "foreign"], [True, "b"]])
def test_checkpoint_rejects_missing_or_ambiguous_asset_order(order):
    snapshot = PipelineCheckpoint(
        job_id="job",
        stage="normalize",
        stage_state={
            execution._GROUPS_KEY: {"a": 0, "b": 0},
            execution._ORDER_KEY: order,
            "analyze_complete_assets": ["a", "b"],
        },
    )
    with pytest.raises(execution.WorkerFailure):
        execution._restore_groups([_asset("a"), _asset("b")], snapshot)
