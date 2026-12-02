import hashlib
from dataclasses import asdict, replace
from types import SimpleNamespace

import pytest
from cryptography.exceptions import InvalidTag

from bundleInspector.core import remote_asset_parse as parsing
from bundleInspector.core.asset_executor import SlotOutcome, WorkerFailure
from bundleInspector.storage.atomic import UnsafePathError


def _request(**kwargs):
    content = b'import "./child.js";'
    return replace(
        parsing.RemoteParseRequest(
            index=0,
            content_hash=hashlib.sha256(content).hexdigest(),
            source_hash=hashlib.sha256(content).hexdigest(),
            url="https://example.test/app.js",
            content=content,
        ),
        **kwargs,
    )


def _worker(
    monkeypatch, *, parsed=None, storage_error=None, ir_error=None, restored=None, store=True
):
    calls = []
    ast = {"type": "Program", "body": []}
    if parsed is None:
        parsed = SimpleNamespace(
            success=True, partial=False, ast=ast, errors=["same", "same"], parser_used="fixture"
        )

    def parse(*_args, **_kwargs):
        calls.append("parse")
        return parsed

    builder = SimpleNamespace(_current_ir=None)

    def build(value, *_args):
        calls.append("ir")
        builder._current_ir = SimpleNamespace(raw_ast=value)
        if ir_error:
            raise ir_error
        return SimpleNamespace(
            imports=[SimpleNamespace(source="./child.js"), SimpleNamespace(source="node:fs")]
        )

    class Store:
        async def store_ast(self, value, content_hash):
            calls.append("persist")
            if storage_error:
                raise storage_error
            return "a" * 16

        async def get_ast(self, content_hash, ast_hash):
            calls.append("restore")
            if storage_error:
                raise storage_error
            return restored

    builder.build = build
    monkeypatch.setattr(parsing, "_parser", SimpleNamespace(parse=parse))
    monkeypatch.setattr(parsing, "_builder", builder)
    monkeypatch.setattr(parsing, "_artifacts", Store() if store else None)
    return calls, builder


def test_summary_preserves_parser_diagnostics_but_contains_no_ast_or_ir(monkeypatch):
    calls, builder = _worker(monkeypatch)
    result = parsing.parse_remote_asset_task(_request())
    assert result.success and result.has_ast and result.ast_persisted
    assert result.errors == ["same", "same"]
    assert result.imports == ("./child.js", "node:fs")
    assert calls == ["parse", "persist", "ir"]
    assert not {"ast", "ir", "raw_ast", "content"} & asdict(result).keys()
    assert builder._current_ir is None


@pytest.mark.parametrize("success", [True, False])
def test_unusable_ast_does_not_persist_or_build_ir(monkeypatch, success):
    calls, _ = _worker(
        monkeypatch,
        parsed=SimpleNamespace(
            success=success,
            partial=True,
            ast=None,
            errors=["partial"],
            parser_used="fixture",
        ),
    )
    result = parsing.parse_remote_asset_task(_request())
    assert not result.has_ast and not result.ast_persisted
    assert result.partial and result.errors == ["partial"]
    assert calls == ["parse"]


def test_recoverable_persistence_failure_preserves_imports_not_durability(monkeypatch):
    calls, _ = _worker(monkeypatch, storage_error=OSError("private path"))
    result = parsing.parse_remote_asset_task(_request())
    assert result.success and result.has_ast and result.imports
    assert not result.ast_persisted and result.ast_hash is None
    assert result.failure_code == "ast_persistence_failed"
    assert "private" not in repr(result)
    assert calls == ["parse", "persist", "ir"]


def test_fatal_storage_integrity_failure_stops_before_ir(monkeypatch):
    calls, _ = _worker(monkeypatch, storage_error=UnsafePathError("private path"))
    result = parsing.parse_remote_asset_task(_request())
    assert result.fatal_storage_error and not result.ast_persisted
    assert calls == ["parse", "persist"]


def test_ir_failure_preserves_parse_and_releases_builder_ast(monkeypatch):
    _, builder = _worker(monkeypatch, ir_error=RecursionError("private IR text"))
    result = parsing.parse_remote_asset_task(_request())
    assert result.success and result.ast_persisted
    assert result.frontier_error == "RecursionError"
    assert result.errors == ["same", "same"]
    assert not result.imports and builder._current_ir is None


def test_normalized_source_hash_is_checked_before_parser(monkeypatch):
    calls, _ = _worker(monkeypatch)
    result = parsing.parse_remote_asset_task(_request(source_hash="0" * 64))
    assert result.failure_code == "parse_source_identity_mismatch"
    assert calls == []


def test_storage_unavailable_still_contributes_imports_without_completion(monkeypatch):
    calls, _ = _worker(monkeypatch, store=False)
    result = parsing.parse_remote_asset_task(_request())
    assert result.imports and not result.ast_persisted
    assert calls == ["parse", "ir"]


def test_restore_authenticates_ast_without_reparsing_or_rewriting(monkeypatch):
    calls, builder = _worker(monkeypatch, restored={"type": "Program", "regex_fallback": True})
    result = parsing.parse_remote_asset_task(
        _request(
            mode="restore",
            content=None,
            ast_hash="a" * 16,
            errors=("saved diagnostic",),
        )
    )
    assert result.success and result.partial and result.ast_persisted
    assert result.errors == ["saved diagnostic"] and result.parser_used == "cache"
    assert calls == ["restore", "ir"]
    assert builder._current_ir is None


@pytest.mark.parametrize("error", [None, InvalidTag(), ValueError("private corruption")])
def test_missing_or_invalid_ast_cannot_be_restored(monkeypatch, error):
    calls, _ = _worker(monkeypatch, restored=None, storage_error=error)
    result = parsing.parse_remote_asset_task(
        _request(mode="restore", content=None, ast_hash="a" * 16)
    )
    assert result.failure_code == "resume_ast_unavailable" and not result.ast_persisted
    assert calls == ["restore"]


@pytest.mark.parametrize(
    "changed",
    [
        {"index": 1},
        {"index": False},
        {"content_hash": "other"},
        {"source_hash": "other"},
    ],
)
def test_result_identity_is_not_inferred_from_completion_order(changed):
    request = _request()
    result = parsing.RemoteParseSummary(0, request.content_hash, request.source_hash)
    for name, value in changed.items():
        setattr(result, name, value)
    asset = SimpleNamespace(content_hash=request.content_hash, normalized_hash=request.source_hash)
    with pytest.raises(WorkerFailure, match="remote_parse_result_identity_invalid"):
        parsing._validated_summary(SlotOutcome(0, result), asset)
