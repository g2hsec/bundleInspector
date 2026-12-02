"""Cross-worker static reuse keeps current source authority and rule execution."""

from __future__ import annotations

import copy
import hashlib
import multiprocessing
import os
import subprocess
import sys
from pathlib import Path

import pytest

from bundleInspector.config import Config, RuleConfig
from bundleInspector.core import static_cache_runtime
from bundleInspector.core.parse_cache_runtime import bind_parser_source, worker_parser
from bundleInspector.parser.ir_builder import IRBuilder
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.detectors import public_config as public
from bundleInspector.rules.engine import RuleEngine
from bundleInspector.rules.semantic_evidence import capture_trusted_endpoint_finding_authority
from bundleInspector.storage.artifact_store import ArtifactStore
from bundleInspector.storage.parse_cache import ProtectedParseCache
from bundleInspector.storage.static_facts_cache import STATIC_CACHE_BACKEND, decode_static_facts

SOURCE = (
    'const endpoint = "https://" + "\\u0061pi.example.test/v1/resource"; fetch(endpoint); '
    'const path = atob("L3YxL2RlY29kZWQ="); fetch(path); '
    'const analytics = "G-" + "ABCDEF1234";'
)


def test_first_reference_construction_preserves_native_producer_contract():
    source = Path(public.__file__).resolve().parents[3]
    script = """
import sys
sys.path.insert(0, sys.argv[1])
from bundleInspector.rules.detectors import public_config
from bundleInspector.core.static_cache_runtime import _known_producer
from bundleInspector.storage.models import JSReference
assert _known_producer()
JSReference(url='https://example.test/app.js')
assert _known_producer()
"""
    subprocess.run([sys.executable, "-I", "-B", "-c", script, str(source)], check=True, timeout=30)


@pytest.fixture(autouse=True)
def deterministic_parser(monkeypatch):
    monkeypatch.delenv("BUNDLEINSPECTOR_NATIVE_PARSER", raising=False)


def _copyreg_slot_names(model: type) -> list[str]:
    """The list `copyreg._slotnames` memoizes on `model` (same algorithm, without memoizing)."""
    names: list[str] = []
    for owner in model.__mro__:
        slots = vars(owner).get("__slots__", ())
        for name in (slots,) if isinstance(slots, str) else slots:
            if name in ("__dict__", "__weakref__"):
                continue
            if name.startswith("__") and not name.endswith("__"):
                stripped = owner.__name__.lstrip("_")
                names.append(f"_{stripped}{name}" if stripped else name)
            else:
                names.append(name)
    return names


@pytest.fixture(autouse=True)
def pristine_static_producer_contract(monkeypatch):
    """Isolate these tests from copy/pickle bookkeeping that earlier tests left behind.

    Copying or pickling an instance makes `copyreg` memoize `__slotnames__` on its class, for the
    rest of the process. A deep copy of an IR that carries the authenticated reparse projection
    (e.g. `test_route_authenticated_recovery_projection.py`) does that to a slotted producer class,
    and the static cache then rightly treats the producer contract as changed and bypasses itself
    in this process. Exactly that memo -- the attribute absent from the registered class shape,
    holding the class's own slot names -- is removed for the test and restored afterwards; any
    other change to the producer still fails the contract check below.
    """
    for _namespace, _bindings, classes in static_cache_runtime._CONTRACTS:
        for model, registered_names, _definition in classes:
            memo = vars(model).get("__slotnames__")
            if (
                "__slotnames__" not in registered_names
                and type(memo) is list
                and memo == _copyreg_slot_names(model)
            ):
                monkeypatch.delattr(model, "__slotnames__")
    assert static_cache_runtime._known_producer(), "static producer contract changed before the test"


def _parser(path, *, enabled=True):
    return worker_parser(Config(performance={
        "execution": "isolated", "static_cache_enabled": enabled,
    }), ArtifactStore(path))


def _input(parser, *, source=SOURCE, url="first.js", file_hash=None):
    digest = hashlib.sha256(source.encode()).hexdigest()
    parsed = parser.parse(source)
    ir = IRBuilder().build(parsed.ast, url, file_hash or digest)
    return ir, AnalysisContext(url, file_hash or digest, source)


def _observe_reads(monkeypatch):
    reads = []
    native = ProtectedParseCache.get

    def get(cache, identity):
        payload = native(cache, identity)
        reads.append((identity, payload))
        return payload

    monkeypatch.setattr(ProtectedParseCache, "get", get)
    return reads


def _analyze(path, enabled, url, file_hash, categories):
    os.environ.pop("BUNDLEINSPECTOR_NATIVE_PARSER", None)
    parser = _parser(path, enabled=enabled)
    body = SOURCE.encode()
    digest = hashlib.sha256(body).hexdigest()
    counts = dict.fromkeys(("producer", "source_gate", "full_gate"), 0)
    codes = {
        public._StaticStringAnalyzer.analyze.__code__: "producer",
        public._static_source_binding_reason.__code__: "source_gate",
        public._static_full_authority_reason.__code__: "full_gate",
    }

    def observe(frame, event, _argument):
        if event == "call" and frame.f_code in codes:
            counts[codes[frame.f_code]] += 1

    with bind_parser_source(parser, digest, digest, body):
        ir, context = _input(parser, url=url, file_hash=file_hash)
        engine = RuleEngine(RuleConfig(enabled_categories=categories))
        engine.register_defaults()
        sys.setprofile(observe)
        try:
            analysis = public.public_static_analysis(ir, context)
            findings = engine.analyze(ir, context)
        finally:
            sys.setprofile(None)
    return {
        "counts": counts, "analysis": analysis,
        "findings": [finding.model_dump(mode="json", exclude={"id", "created_at"}) for finding in findings],
        "grants": sum(capture_trusted_endpoint_finding_authority(finding) is not None for finding in findings),
        "metadata": context.metadata,
    }


def _spawn_analyze(path, enabled, url, file_hash, categories, output):
    output.put(_analyze(path, enabled, url, file_hash, categories))


def _run_spawn(path, *, enabled, url, file_hash, categories):
    context = multiprocessing.get_context("spawn")
    output = context.Queue()
    process = context.Process(target=_spawn_analyze, args=(
        path, enabled, url, file_hash, categories, output,
    ))
    try:
        process.start()
        result = output.get(timeout=30)
        process.join(10)
        assert process.exitcode == 0
        return result
    finally:
        if process.is_alive():
            process.terminate()
        process.join(10)
        if process.is_alive():
            process.kill()
            process.join(10)
        output.close()
        output.join_thread()


def test_cross_worker_static_reuse_revalidates_authority_and_rebinds_current_rule_results(tmp_path):
    path = tmp_path / "artifacts"
    cold = _run_spawn(path, enabled=True, url="first.js", file_hash="a" * 64, categories=["endpoint", "config"])
    warm = _run_spawn(path, enabled=True, url="second.js", file_hash="b" * 64, categories=["endpoint"])
    reference = _analyze(path, False, "second.js", "b" * 64, ["endpoint"])
    assert cold["counts"]["producer"] == 1
    assert warm["counts"]["producer"] == 0
    assert warm["counts"]["source_gate"] >= 1 and warm["counts"]["full_gate"] >= 1
    assert warm["analysis"] == reference["analysis"]
    assert warm["analysis"].authority_valid and warm["analysis"].atob_candidates
    assert warm["findings"] == reference["findings"] and warm["findings"]
    assert warm["grants"] == reference["grants"]
    assert all(finding["evidence"]["file_url"] == "second.js" for finding in warm["findings"])
    assert all(finding["evidence"]["file_hash"] == "b" * 64 for finding in warm["findings"])
    assert all(candidate.source_file_hash in {None, "b" * 64} for candidate in warm["analysis"].candidates)
    assert any(candidate.source_file_hash == "b" * 64 for candidate in warm["analysis"].candidates)
    assert warm["metadata"] == reference["metadata"]
    entries = list((path / "ast").glob("*.pcache"))
    assert len(entries) == 1
    assert b"api.example.test" not in entries[0].read_bytes()


@pytest.mark.parametrize("fault", ["source", "hash", "partial"])
def test_current_authority_failure_never_reads_static_facts(tmp_path, monkeypatch, fault):
    parser = _parser(tmp_path)
    body = SOURCE.encode()
    digest = hashlib.sha256(body).hexdigest()
    reads = _observe_reads(monkeypatch)
    with bind_parser_source(parser, digest, digest, body):
        ir, context = _input(parser)
        assert public.public_static_analysis(ir, context).authority_valid
        reads.clear()
        ir, context = _input(parser)
        if fault == "source":
            context.source_content = SOURCE.replace("resource", "changed!")
        elif fault == "hash":
            context.file_hash = "f" * 64
        else:
            ir.partial = True
        assert not public.public_static_analysis(ir, context).authority_valid
    assert not reads


def test_incomplete_native_static_work_is_never_persisted(tmp_path, monkeypatch):
    parser = _parser(tmp_path)
    body = SOURCE.encode()
    digest = hashlib.sha256(body).hexdigest()
    monkeypatch.setattr(public, "_MAX_STATIC_CANDIDATES", 1)
    with bind_parser_source(parser, digest, digest, body):
        for _ in range(2):
            ir, context = _input(parser)
            assert not public.public_static_analysis(ir, context).authority_valid
            assert context.metadata["analysis_incomplete"]
    assert list((tmp_path / "ast").glob("*.pcache")) == []


@pytest.mark.parametrize("change", ["producer", "producer_defaults", "noninteger_budget", "custom_storage"])
def test_changed_non_native_producer_contract_bypasses_static_reuse(tmp_path, monkeypatch, change):
    parser = _parser(tmp_path)
    body = SOURCE.encode()
    digest = hashlib.sha256(body).hexdigest()
    reads = _observe_reads(monkeypatch)
    custom_reads = []
    with bind_parser_source(parser, digest, digest, body):
        ir, context = _input(parser)
        assert public.public_static_analysis(ir, context).authority_valid
        reads.clear()
        if change == "producer":
            original = public._StaticStringAnalyzer.analyze

            def analyze(self):
                return original(self)

            monkeypatch.setattr(public._StaticStringAnalyzer, "analyze", analyze)
        elif change == "producer_defaults":
            initializer = public._StaticStringAnalyzer.__init__
            monkeypatch.setattr(initializer, "__kwdefaults__", {
                **initializer.__kwdefaults__, "enable_degraded_replay": False,
            })
        elif change == "noninteger_budget":
            monkeypatch.setattr(public, "_MAX_STATIC_CANDIDATES", 4096.0)
        else:
            class CustomStorage:
                def get(self, identity):
                    custom_reads.append(identity)
                    raise AssertionError("custom storage must not supply static facts")

            parser._cache = CustomStorage()
        ir, context = _input(parser)
        assert public.public_static_analysis(ir, context).authority_valid
    assert not reads
    assert not custom_reads


def test_static_payload_is_closed_and_has_no_authority_or_source_identity(tmp_path, monkeypatch):
    parser = _parser(tmp_path)
    body = SOURCE.encode()
    digest = hashlib.sha256(body).hexdigest()
    reads = _observe_reads(monkeypatch)
    with bind_parser_source(parser, digest, digest, body):
        ir, context = _input(parser, file_hash="a" * 64)
        assert public.public_static_analysis(ir, context).authority_valid
    identity, _ = reads[0]
    assert identity.parser_backend == STATIC_CACHE_BACKEND
    payload = parser._cache.get(identity)
    assert payload is not None
    assert set(payload.ast) == {"schema", "ast_graph", "facts"}
    assert not {"authority_valid", "source_binding_valid", "file_url", "file_hash"} & set(payload.ast["facts"])
    assert all("source_file_hash" not in candidate for candidate in payload.ast["facts"]["candidates"])
    payload.ast["facts"]["authority_valid"] = True
    with pytest.raises(ValueError, match="fields"):
        decode_static_facts(payload, ast_digest=payload.ast["ast_graph"], file_hash="b" * 64)
    del payload.ast["facts"]["authority_valid"]
    payload.ast["facts"]["candidates"][0]["value"] = object()
    with pytest.raises(ValueError, match="text"):
        decode_static_facts(payload, ast_digest=payload.ast["ast_graph"], file_hash="b" * 64)


@pytest.mark.parametrize("change", ["native_copy", "nonempty_slots", "custom_slots", "extra_hook"])
def test_native_copy_metadata_preserves_static_cache_without_accepting_class_hooks(tmp_path, monkeypatch, change):
    class EmptyList(list):
        pass

    analyzer = public._StaticStringAnalyzer
    # Register restoration before copyreg creates its otherwise harmless cache.
    original = vars(analyzer).get("__slotnames__")
    monkeypatch.setattr(analyzer, "__slotnames__", original, raising=False)
    monkeypatch.delattr(analyzer, "__slotnames__")
    copy.copy(object.__new__(analyzer))
    assert vars(analyzer)["__slotnames__"] == []
    if change == "nonempty_slots":
        monkeypatch.setattr(analyzer, "__slotnames__", ["injected"])
    elif change == "custom_slots":
        monkeypatch.setattr(analyzer, "__slotnames__", EmptyList())
    elif change == "extra_hook":
        monkeypatch.setattr(analyzer, "unexpected_hook", lambda: None, raising=False)
    parser = _parser(tmp_path)
    body = SOURCE.encode()
    digest = hashlib.sha256(body).hexdigest()
    reads = _observe_reads(monkeypatch)
    with bind_parser_source(parser, digest, digest, body):
        ir, context = _input(parser)
        assert public.public_static_analysis(ir, context).authority_valid
    assert bool(reads) is (change == "native_copy")
