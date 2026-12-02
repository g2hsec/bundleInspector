"""Keep source references without promoting names into endpoints or disclosure."""

import pytest

from bundleInspector.parser.chunk_analyzer import ChunkAnalyzer
from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.detectors.debug import DebugDetector


def matches(source, detector):
    parsed = parse_js(source)
    assert parsed.success and not parsed.partial
    context = AnalysisContext(file_url="evidence.js", file_hash="source", source_content=source)
    return list(detector.match(build_ir(parsed.ast, context.file_url, context.file_hash), context))


@pytest.mark.parametrize("word", ["trace", "dump", "phpinfo", "server-status", "profiler"])
def test_bare_method_names_are_not_paths(word):
    assert not matches(f'const methods = ["{word}"];', DebugDetector())
    assert any(r.extracted_value == f"/{word}" for r in matches(f'const path = "/{word}";', DebugDetector()))


@pytest.mark.parametrize("path", ["/_nuxt", "/_next", "/_nuxt?x=1", "/_next#x"])
def test_framework_asset_root_is_not_a_hidden_service(path):
    assert not matches(f'const path = "{path}";', DebugDetector())


def test_source_map_reference_does_not_assert_availability_or_disclosure():
    rows = matches('//# sourceMappingURL=missing.js.map', DebugDetector())
    assert len(rows) == 1
    row = rows[0]
    assert row.value_type == "source_map_reference"
    assert "disclosure" not in row.title.lower()
    assert "disclosure" not in row.tags
    assert "unverified" in row.description


@pytest.mark.parametrize("path", ["https://cdn.example.test/a.js", "./a.1234abcd.js", "./pages/Admin.tsx"])
def test_import_module_path_does_not_establish_route(path):
    rows = matches(f'import("{path}");', ChunkAnalyzer())
    imports = [row for row in rows if row.value_type == "dynamic_import"]
    assert len(imports) == 1
    assert imports[0].metadata["import_path"] == path
    assert "inferred_route" not in imports[0].metadata


def test_chunk_identifier_preserved_as_module_reference():
    rows = matches('const chunks = {"entry": "src_pages_Admin"};', ChunkAnalyzer())
    assert not [row for row in rows if row.value_type == "chunk_route"]
    assert any(row.extracted_value == "src_pages_Admin" and row.value_type == "chunk_module" for row in rows)


@pytest.mark.parametrize(("source", "kind"), [
    ('import("./entry.js");', "module_reference"),
    ('__vite__mapDeps([1,2]);', "code_usage"),
    ('__webpack_require__.p="/assets/";', "string_clue"),
])
def test_pattern_based_bundler_inventory_does_not_claim_parsed_syntax(source, kind):
    detector = ChunkAnalyzer()
    context = AnalysisContext(file_url="evidence.js", file_hash="source", source_content=source)
    rows = matches(source, detector)
    assert rows
    for row in rows:
        finding = detector.to_finding(row, context)
        assert finding.meaning.kind == kind
        assert finding.meaning.basis == "text"
        assert finding.meaning.security_impact == "not_assessed"
