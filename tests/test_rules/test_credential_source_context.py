"""Source credential roles preserve uncertainty and the individual occurrence."""

import pytest

from bundleInspector.config import Config
from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.engine import RuleEngine
from bundleInspector.rules.source_context import credential_source_context
from bundleInspector.storage.models import Category
from tests.test_rules.test_source_syntax_projection import TABLE, TOKEN


def scan(source):
    parsed = parse_js(source)
    assert parsed.success and not parsed.partial
    ctx = AnalysisContext(file_url="context.js", file_hash="source", source_content=source)
    ir = build_ir(parsed.ast, ctx.file_url, ctx.file_hash)
    engine = RuleEngine(Config().rules)
    engine.register_defaults()
    return [f for f in engine.analyze(ir, ctx) if f.category == Category.SECRET], ir, ctx


@pytest.mark.parametrize(("source", "role"), [
    (f'const opaque="{TOKEN}";const body="&_csrf="+encodeURIComponent(opaque);', "csrf"),
    (f'const opaque="{TOKEN}";const body="&_sessionID="+opaque;', "session"),
    (f'const opaque="{TOKEN}";const options={{authorization:opaque}};', "authentication"),
    (f'const opaque="{TOKEN}";settings.password=opaque;', "password"),
    (f'const opaque="{TOKEN}";const options={{["api_key"]:opaque}};', "api_key"),
])
def test_exact_declared_use_is_preserved_without_validity_promotion(source, role):
    rows, _, _ = scan(source)
    row = next(f for f in rows if f.extracted_value == TOKEN)
    assert row.meaning.source_context_roles == (role,)
    assert row.meaning.source_context_basis == "syntax"
    assert row.meaning.security_impact == "unverified"
    assert row.confidence.value == "low"
    assert "entropy-no-context" not in row.tags
    assert row.metadata["source_context"][0]["validity"] == "unverified"


def test_obfuscated_form_context_is_conditional_and_not_native_request_proof():
    rows, _, _ = scan(TABLE + "const alias=decode;const body=alias(14)+encodeURIComponent(alias(15));")
    row = next(f for f in rows if f.extracted_value == TOKEN)
    assert row.meaning.source_context_roles == ("csrf",)
    assert row.meaning.source_context_basis == "conditional_table_projection"
    assert "conditional_projection_unverified" in row.meaning.limitations


@pytest.mark.parametrize("middle", [
    "opaque=unknown;const body='&_csrf='+opaque;",
    "for(opaque of values){}const body='&_csrf='+opaque;",
    "for({value:opaque} of values){}const body='&_csrf='+opaque;",
    "for(opaque in values){}const body='&_csrf='+opaque;",
    "function f(opaque){return '&_csrf='+opaque}",
    "const body='&_csrf='+unrelated;",
])
def test_reassignment_shadowing_and_neighbor_names_do_not_relabel_literal(middle):
    rows, _, _ = scan(f'let opaque="{TOKEN}";' + middle)
    row = next(f for f in rows if f.extracted_value == TOKEN)
    assert row.meaning.source_context_roles == ()


def test_same_value_in_another_occurrence_does_not_inherit_role():
    source = f'const first="{TOKEN}";const second="{TOKEN}";const body="&_csrf="+second;'
    rows, _, _ = scan(source)
    matches = sorted((f for f in rows if f.extracted_value == TOKEN), key=lambda f: f.evidence.column)
    assert len(matches) == 2
    assert matches[0].meaning.source_context_roles == ()
    assert matches[1].meaning.source_context_roles == ("csrf",)


def test_forged_source_tree_cannot_add_context_to_existing_finding():
    rows, ir, ctx = scan(f'const opaque="{TOKEN}";')
    ir.raw_ast["body"] = parse_js(f'const csrf="{TOKEN}";').ast["body"]
    assert credential_source_context(rows, ir, ctx) == {}


def test_non_bmp_source_prefix_does_not_detach_occurrence_identity():
    rows, _, _ = scan(f'const icon="😀";const opaque="{TOKEN}";const body="&_csrf="+opaque;')
    row = next(f for f in rows if f.extracted_value == TOKEN)
    assert row.meaning.source_context_roles == ("csrf",)


@pytest.mark.parametrize(("source", "role"), [
    (f'const password="{TOKEN}";', "password"),
    (f'const opaque="{TOKEN}";const header="Bearer "+opaque;const options={{authorization:header}};', "authentication"),
    (f'const opaque="{TOKEN}";const options={{authorization:`Bearer ${{opaque}}`}};', "authentication"),
    (f'const opaque="{TOKEN}";const body=`_csrf=${{opaque}}&ordinary=1`;', "csrf"),
])
def test_composed_fields_keep_individual_literal_context(source, role):
    rows, _, _ = scan(source)
    matches = [f for f in rows if f.extracted_value == TOKEN]
    assert matches
    assert all(f.meaning.source_context_roles == (role,) for f in matches)
