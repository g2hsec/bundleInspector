"""Source projections are bounded clues, never executable-code or native-call authority."""

import pytest

from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.request_sites import request_site_candidates
from bundleInspector.rules.source_syntax import SourceSyntax, SyntaxBudgetExceeded, source_syntax

TOKEN = "Q7m2V9p4R8x1K6w3D5y0N2t9"
TABLE = '''
function strings(){var data=['&_csrf=',TOKEN,'2','/api/review','open','POST'];strings=function(){return data};return strings()}
function decode(i,unused){var data=strings();return decode=function(index,ignored){index=index-10;var value=data[index];return value},decode(i,unused)}
(function(factory,expected){var read=decode,data=factory();while(!![]){try{var checksum=parseInt(read(10));if(checksum===expected)break;else data.push(data.shift())}catch(error){data.push(data.shift())}}})(strings,2);
'''.replace("TOKEN", repr(TOKEN))


def prepare(source):
    parsed = parse_js(source)
    assert parsed.success and not parsed.partial
    ctx = AnalysisContext(file_url="projection.js", file_hash="source", source_content=source)
    ir = build_ir(parsed.ast, ctx.file_url, ctx.file_hash)
    return ir, ctx, source_syntax(ir, ctx)


def test_table_relationship_retains_exact_origin_and_conditional_basis():
    source = TABLE + "const alias=decode;const target=alias(11);"
    _, _, facts = prepare(source)
    assert facts is not None and len(facts.decoders) == 1
    call = next(n for n in facts.nodes if n.get("type") == "CallExpression" and (n.get("callee") or {}).get("name") == "alias")
    result = facts.project(call)
    assert result and result.value == "/api/review" and result.conditional
    assert len(result.origins) == 1
    start, end = result.origins[0]
    assert source[start:end] == "'/api/review'"


def test_conditional_member_projection_preserves_request_without_native_authority():
    ir, ctx, _ = prepare(TABLE + "const xhr=new XMLHttpRequest();xhr[decode(12)](decode(13),decode(11));")
    rows = list(request_site_candidates(ir, ctx, set()))
    assert len(rows) == 1
    assert rows[0].extracted_value == "/api/review"
    assert rows[0].metadata["evidence_basis"] == "conditional_table_projection"
    assert rows[0].metadata["expected_method"] == "POST"
    assert "request_contract" not in rows[0].metadata


@pytest.mark.parametrize("expression", ["decode(11)+'/item'", "`${decode(11)}/item`", "target"])
def test_composition_does_not_drop_conditional_projection_limit(expression):
    ir, ctx, _ = prepare(TABLE + f"const target=decode(11)+'/item';navigator.sendBeacon({expression});")
    rows = list(request_site_candidates(ir, ctx, set()))
    assert len(rows) == 1
    assert rows[0].extracted_value == "/api/review/item"
    assert rows[0].metadata["evidence_basis"] == "conditional_table_projection"


@pytest.mark.parametrize("source", [
    TABLE.replace("strings,2", "strings,3"),
    TABLE.replace("data.push(data.shift())", "data.unshift(data.pop())"),
    TABLE.replace("parseInt(read(10))", "unknown(read(10))"),
    TABLE.replace("index=index-10", "index=index*10"),
    TABLE.replace("return value}", "return 'different'}"),
    TABLE.replace("while(!![])", "while(false)"),
    TABLE.replace("decode(i,unused)}", "'different'}"),
    "const parseInt=custom;" + TABLE,
    TABLE.replace("function decode", "async function decode"),
])
def test_unsupported_table_shapes_do_not_generate_projected_calls(source):
    _, _, facts = prepare(source)
    assert facts is not None and not facts.decoders


def test_reassigned_alias_does_not_inherit_decoder_declaration():
    _, _, facts = prepare(TABLE + "let alias=decode;alias=custom;alias(11);")
    call = next(n for n in facts.nodes if n.get("type") == "CallExpression" and (n.get("callee") or {}).get("name") == "alias")
    assert facts.project(call) is None


def test_cache_requires_current_source_authority():
    ir, ctx, facts = prepare('navigator.sendBeacon("/known");')
    # The index is cached; every call is a new consumer session over it.
    again = source_syntax(ir, ctx)
    assert again is not facts and again.nodes is facts.nodes and again.scopes is facts.scopes
    ir.raw_ast["body"] = parse_js('navigator.sendBeacon("/forged");').ast["body"]
    assert source_syntax(ir, ctx) is None


def test_oversized_literal_is_not_published_as_a_truncated_path():
    ir, ctx, _ = prepare('navigator.sendBeacon("/' + "a" * 9000 + '");')
    assert list(request_site_candidates(ir, ctx, set())) == []
    assert any(e["reason"] == "syntax_value_length" for e in ctx.metadata["analysis_incomplete"])


def test_projection_has_a_work_bound_per_consumer_session():
    ir, ctx, facts = prepare('const x="/known";navigator.sendBeacon(x);')
    facts.work = 400_000
    with pytest.raises(SyntaxBudgetExceeded):
        facts.shape(facts.nodes[-1])
    # The bound belongs to that consumer: another session still resolves the same node.
    other = source_syntax(ir, ctx)
    assert other.work == 0 and other.shape(other.nodes[-1]) is not None


def test_static_interpreter_cap_does_not_erase_independently_parsed_syntax(monkeypatch):
    from bundleInspector.rules.detectors import public_config

    monkeypatch.setattr(public_config, "_MAX_STATIC_AST_NODES", 20)
    source = 'const values=[0,1,2,3,4,5,6,7,8,9,10];navigator.sendBeacon("/source");'
    ir, ctx, facts = prepare(source)
    assert facts is not None
    rows = list(request_site_candidates(ir, ctx, set()))
    assert [row.extracted_value for row in rows] == ["/source"]
    # SHARED-01: the node cap keeps the parser-sealed binding (advanced facts only are dropped).
    analysis = public_config.public_static_analysis(ir, ctx)
    assert analysis.source_binding_valid and not analysis.authority_valid
    assert any(
        event["reason"] == "ast_node_cap" and event["details"]["coverage_preserved"] is True
        for event in ctx.metadata["analysis_incomplete"]
    )


def test_capped_source_reparse_cannot_borrow_injected_ir_calls(monkeypatch):
    from bundleInspector.rules.detectors import public_config

    monkeypatch.setattr(public_config, "_MAX_STATIC_AST_NODES", 20)
    source = 'const values=[0,1,2,3,4,5,6,7,8,9,10];navigator.sendBeacon("/source");'
    ir, ctx, _ = prepare(source)
    ir.raw_ast["body"].append(parse_js('navigator.sendBeacon("/forged");').ast["body"][0])
    rows = list(request_site_candidates(ir, ctx, set()))
    assert [row.extracted_value for row in rows] == ["/source"]
    ctx.source_content = source.replace("/source", "/changed")
    assert source_syntax(ir, ctx) is None


def test_conditional_method_projection_keeps_its_assumptions():
    ir, ctx, _ = prepare(TABLE + 'const xhr=new XMLHttpRequest();xhr.open(decode(13),"/direct");')
    rows = list(request_site_candidates(ir, ctx, set()))
    assert len(rows) == 1 and rows[0].metadata["expected_method"] == "POST"
    assert rows[0].metadata["evidence_basis"] == "conditional_table_projection"
    assert "declared_table_and_decoder" in rows[0].metadata["projection_assumptions"]


def test_conditional_navigator_projection_keeps_its_assumptions():
    table = TABLE.replace("'POST'", "'POST','navigator'")
    ir, ctx, _ = prepare(table + 'window[decode(14)].sendBeacon("/direct");')
    rows = list(request_site_candidates(ir, ctx, set()))
    assert len(rows) == 1 and rows[0].metadata["request_family"] == "beacon"
    assert rows[0].metadata["evidence_basis"] == "conditional_table_projection"


@pytest.mark.parametrize("write", [
    "for(target of values){}", "for(target in values){}",
    "for({url:target} of values){}", "for([target] of values){}",
])
def test_iteration_assignment_cannot_reuse_old_target_initializer(write):
    ir, ctx, _ = prepare('let target="/old";' + write + 'navigator.sendBeacon(target);')
    rows = list(request_site_candidates(ir, ctx, set()))
    assert len(rows) == 1 and rows[0].extracted_value == "${dynamic}"


@pytest.mark.parametrize("write", [
    "[navigator.sendBeacon]=handlers;",
    "({method:navigator.sendBeacon}=handlers);",
    "for(navigator.sendBeacon of handlers){}",
    "for({method:navigator.sendBeacon} of handlers){}",
])
def test_pattern_and_iteration_writes_reject_known_callee_replacements(write):
    ir, ctx, _ = prepare(write + 'navigator.sendBeacon("/not-beacon");')
    assert list(request_site_candidates(ir, ctx, set())) == []


@pytest.mark.parametrize("write", [
    "[target]=values;", "({url:target}=values);", "[...target]=values;",
    "({url:[target=defaultUrl]}=values);", "for([target=defaultUrl] of values){}",
])
def test_nested_pattern_writes_invalidate_declaration_projection(write):
    ir, ctx, _ = prepare('let target="/old";' + write + 'navigator.sendBeacon(target);')
    rows = list(request_site_candidates(ir, ctx, set()))
    assert len(rows) == 1 and rows[0].extracted_value == "${dynamic}"


@pytest.mark.parametrize("write", [
    "for(let target of values){}", "for(const target in values){}",
    "for(const {url:target} of values){}",
    "({[target]:other=target}=values);", "[other=target]=values;",
    "[navigator.other]=values;",
])
def test_unrelated_targets_keys_and_defaults_do_not_invalidate_reads(write):
    ir, ctx, _ = prepare('const target="/kept";' + write + 'navigator.sendBeacon(target);')
    rows = list(request_site_candidates(ir, ctx, set()))
    assert len(rows) == 1 and rows[0].extracted_value == "/kept"
    assert rows[0].metadata["evidence_basis"] == "syntax"


@pytest.mark.parametrize("language_hint", ["jsx", "tsx"])
def test_jsx_security_projection_alias_does_not_erase_original_syntax(language_hint):
    source = (
        'const markup="safe";const C=()=> <div dangerouslySetInnerHTML={{__html:markup}} />;'
        'navigator.sendBeacon("/api/jsx");'
    )
    parsed = parse_js(source, language_hint=language_hint)
    assert parsed.success and not parsed.partial
    context = AnalysisContext(file_url=f"fixture.{language_hint}", file_hash="source", source_content=source)
    ir = build_ir(parsed.ast, context.file_url, context.file_hash)
    facts = source_syntax(ir, context)
    assert facts is not None
    assert facts.nodes_by_type.get("AssignmentExpression", []) == []
    assert [row.extracted_value for row in request_site_candidates(ir, context, set())] == ["/api/jsx"]
    assert not any(event.get("component") == "source_syntax"
                   for event in context.metadata.get("analysis_incomplete", []))
    projection = parsed.ast["body"][1]["declarations"][0]["init"]["body"]["securityProjections"][0]
    projection["right"]["name"] = "forged"
    assert source_syntax(ir, context) is None


def test_repeated_source_node_is_not_accepted_as_a_projection_alias():
    parsed = parse_js('const target="/api/original";')
    parsed.ast["body"].append(parsed.ast["body"][0])
    with pytest.raises(SyntaxBudgetExceeded, match="syntax_node_inventory"):
        SourceSyntax(parsed.ast)
