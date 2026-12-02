"""Production-spelled acceptance cases for FIX-R3Z (review R3-08): DOMPurify through bundler bindings.

Each fixture in ``tests/fixtures/production_spellings_r3z`` is a production spelling of a bundler
reaching DOMPurify: a webpack 5 chunk that carries the DOMPurify module (``r.Z.sanitize``), an app chunk
whose DOMPurify module lives in another chunk, webpack 4's ``n.n`` default getter (``o().sanitize``),
Vite/Rollup chunks importing a hashed ``purify.es-*.js`` chunk or an unidentified chunk under compiled
React's ``dangerouslySetInnerHTML``, a Rollup IIFE with DOMPurify inlined, esbuild's DOMPurify called in
place (``var pi=function t(){...}()``, as a public site ships it), a Browserify bundle requiring
``./vendor/purify.min.js``, and a sanitized value reaching a code sink. They run through the full
in-process ``RuleEngine`` on both parse paths.

The fixtures live outside ``tests/fixtures/production_shapes``: that tree is governed by the shared
acceptance module (``test_production_bundle_shapes.py::test_gov01_every_production_fixture_is_exercised``
requires every file in it to be named by the two shared modules, which this package does not edit). The
same governance checks are applied here to this directory.
"""

from __future__ import annotations

import functools
import hashlib
from pathlib import Path
from typing import Any

import pytest

from bundleInspector.config import Config
from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.parser.language import language_hint_from_path
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.engine import RuleEngine
from bundleInspector.storage.models import Finding
from scripts import verify_distribution_contents as distribution_verifier

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "production_spellings_r3z"
_POSSIBLE = "sanitize_method_identity_unknown"
_IDENTITY = "dompurify_identity_by_module_evidence"
_JSX_SHAPE = "jsx_factory_shape_is_react"


@functools.cache
def _sinks(name: str, hinted: bool) -> tuple[tuple[Any, ...], ...]:
    raw = (FIXTURES / name).read_bytes()
    source = raw.decode("utf-8")
    parsed = (
        parse_js(source, language_hint=language_hint_from_path(name)) if hinted else parse_js(source)
    )
    assert parsed.success and parsed.ast is not None and not parsed.partial, parsed.errors
    digest = hashlib.sha256(raw).hexdigest()
    ir = build_ir(parsed.ast, name, digest)
    context = AnalysisContext(
        file_url=name, file_hash=digest, source_content=source, is_first_party=True
    )
    engine = RuleEngine(Config().rules)
    engine.register_defaults()
    return tuple(_row(finding) for finding in engine.analyze(ir, context) if finding.category.value == "sink")


def _row(finding: Finding) -> tuple[Any, ...]:
    metadata = finding.metadata or {}
    return (
        finding.value_type,
        finding.extracted_value,
        finding.evidence.line,
        finding.severity.value,
        finding.confidence.value,
        metadata.get("evidence"),
        tuple(metadata.get("provenance_assumptions") or ()),
        "sanitizer_possible" in (finding.tags or []),
    )


def _indicator(sink: str, line: int) -> tuple[Any, ...]:
    return ("dom_html_sink", sink, line, "high", "medium", None, (), False)


def _flow(
    sink: str,
    line: int,
    confidence: str,
    assumptions: tuple[str, ...],
    possible: bool,
) -> tuple[Any, ...]:
    return ("taint_flow", f"URL/location -> {sink}", line, "high", confidence, "probable", assumptions, possible)


CASES: dict[str, list[tuple[Any, ...]]] = {
    # DOMPurify identity established by evidence: an HTML sanitizer, the sink indicator remains.
    "webpack5_dompurify_vendor_chunk.js": [_indicator("innerHTML=", 15)],
    "vite_react_purify_chunk.js": [
        ("dom_html_sink", "dangerouslySetInnerHTML", 3, "high", "medium", None, (), False)
    ],
    "rollup_inlined_dompurify.js": [_indicator("innerHTML=", 11)],
    # esbuild's inline DOMPurify, called in place (the spelling of a public site's bundle).
    "esbuild_inline_dompurify_iife.js": [_indicator("innerHTML=", 9)],
    "browserify_purify_require.js": [_indicator("innerHTML=", 6)],
    # Identity only name-shaped: the flow is kept, demoted (LOW, tag, assumption).
    "webpack5_app_chunk_external_purify.js": [
        _indicator("innerHTML=", 5),
        _flow("innerhtml=", 5, "low", (_POSSIBLE,), True),
    ],
    "webpack4_jsonp_interop_getter.js": [
        _indicator("innerHTML=", 4),
        _flow("innerhtml=", 4, "low", (_POSSIBLE,), True),
    ],
    "vite_unknown_sanitize_chunk.js": [
        ("dom_html_sink", "dangerouslySetInnerHTML", 3, "high", "medium", None, (), False),
        _flow("dangerouslySetInnerHTML", 3, "low", (_POSSIBLE, _JSX_SHAPE), True),
    ],
    # A sanitized value at a code sink stays a flow, under the identity assumption.
    "purify_chunk_code_sink.js": [
        ("code_eval_sink", "new Function()", 3, "high", "medium", None, (), False),
        _flow("new Function()", 3, "medium", (_IDENTITY,), False),
    ],
}


@pytest.mark.parametrize("hinted", [False, True], ids=["unhinted", "hinted"])
@pytest.mark.parametrize("name", sorted(CASES))
def test_r3_08_production_spelling(name: str, hinted: bool) -> None:
    assert sorted(_sinks(name, hinted), key=repr) == sorted(CASES[name], key=repr)


def test_r3_08_sanitized_bundles_report_no_taint_flow_but_keep_the_sink() -> None:
    for name in (
        "webpack5_dompurify_vendor_chunk.js",
        "vite_react_purify_chunk.js",
        "rollup_inlined_dompurify.js",
        "esbuild_inline_dompurify_iife.js",
        "browserify_purify_require.js",
    ):
        rows = _sinks(name, True)
        assert [row for row in rows if row[0] == "taint_flow"] == [], name
        assert [row for row in rows if row[0] == "dom_html_sink"], name


def test_r3_08_demoted_flows_name_their_reason() -> None:
    raw = (FIXTURES / "webpack5_app_chunk_external_purify.js").read_bytes()
    source = raw.decode("utf-8")
    parsed = parse_js(source)
    assert parsed.ast is not None
    digest = hashlib.sha256(raw).hexdigest()
    ir = build_ir(parsed.ast, "app.js", digest)
    context = AnalysisContext(file_url="app.js", file_hash=digest, source_content=source)
    engine = RuleEngine(Config().rules)
    engine.register_defaults()

    flows = [finding for finding in engine.analyze(ir, context) if finding.value_type == "taint_flow"]

    assert [finding.metadata["sanitizer_possible"] for finding in flows] == [
        {"call": "r.Z.sanitize()", "reason": "module 7856 is not in this file"}
    ]


# ------------------------------------------------------------------------- fixture governance


def test_r3z_every_fixture_is_exercised() -> None:
    assert sorted(path.name for path in FIXTURES.iterdir() if path.is_file()) == sorted(CASES)


@pytest.mark.parametrize("hinted", [False, True], ids=["unhinted", "hinted"])
def test_r3z_fixtures_parse_completely(hinted: bool) -> None:
    failures = []
    for path in sorted(FIXTURES.glob("*.js")):
        source = path.read_text(encoding="utf-8")
        parsed = (
            parse_js(source, language_hint=language_hint_from_path(path.name))
            if hinted
            else parse_js(source)
        )
        if not parsed.success or parsed.partial or parsed.ast is None:
            failures.append((path.name, parsed.errors[:2]))
    assert not failures


def test_r3z_fixture_files_are_admissible_to_the_reviewed_distribution() -> None:
    repository_root = FIXTURES.parents[2]
    rejected = []
    for path in sorted(item for item in FIXTURES.rglob("*") if item.is_file()):
        relative = path.relative_to(repository_root).as_posix()
        try:
            distribution_verifier._validate_archive_path(relative, "fixture")
            distribution_verifier._validate_payload_path(relative, "fixture")
        except distribution_verifier.DistributionVerificationError as error:
            rejected.append(str(error))
    assert not rejected
