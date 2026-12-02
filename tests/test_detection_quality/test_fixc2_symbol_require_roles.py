"""FIX-C2 item (1): proven public roles for ``Symbol(description)`` and CommonJS module specifiers.

``Symbol.for(key)`` already owned a public name (``test_secret_safe_roles.py``). A symbol description
(``Symbol("kIsForOnEventAttribute")``) and a module specifier (``require("node:stream/promises")``)
are the same kind of program name. Both roles go through the existing proof: the callee must be the
unshadowed, never-replaced global (``stable_browser_name_call``); every unproven shape keeps the
value in the entropy lane. The opaque token is synthetic (no credential); provider values come from
``tests/fixtures/fake_secrets.py``.
"""

from __future__ import annotations

import json

import pytest

from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.detectors.secrets import SecretDetector
from bundleInspector.rules.semantic_evidence import SafeStringRole, collect_safe_string_roles
from bundleInspector.storage.models import Finding
from tests.fixtures.fake_secrets import FAKE_AWS_ACCESS_KEY, FAKE_STRIPE_LIVE

_OPAQUE_TOKEN = "aX9bY2cZmN4pQ7rT8sV1wU3xT5yS"


def _scan(source: str) -> tuple[list[Finding], AnalysisContext]:
    parsed = parse_js(source)
    assert parsed.success
    assert parsed.ast is not None
    ir = build_ir(parsed.ast, "safe-role.js", "safe-role-hash")
    context = AnalysisContext(
        file_url="safe-role.js",
        file_hash="safe-role-hash",
        source_content=source,
    )
    return list(SecretDetector().match(ir, context)), context


def _potential_values(source: str) -> set[str]:
    findings, _context = _scan(source)
    return {
        finding.extracted_value
        for finding in findings
        if finding.value_type == "potential_secret"
    }


def _roles(source: str) -> dict[str, SafeStringRole]:
    parsed = parse_js(source)
    assert parsed.success
    assert parsed.ast is not None
    ir = build_ir(parsed.ast, "safe-role.js", "safe-role-hash")
    context = AnalysisContext(
        file_url="safe-role.js",
        file_hash="safe-role-hash",
        source_content=source,
    )
    return {key[2]: role for key, role in collect_safe_string_roles(ir, context).items()}


@pytest.mark.parametrize(
    ("expression", "counter"),
    [
        ("Symbol(VALUE)", "safe_browser_api_name"),
        ("window.Symbol(VALUE)", "safe_browser_api_name"),
        ("globalThis.Symbol(VALUE)", "safe_browser_api_name"),
        ("require(VALUE)", "safe_module_specifier"),
        ("require.resolve(VALUE)", "safe_module_specifier"),
    ],
)
def test_symbol_description_and_module_specifier_suppress_only_their_occurrence(
    expression: str,
    counter: str,
) -> None:
    literal = json.dumps(_OPAQUE_TOKEN)
    source = expression.replace("VALUE", literal) + f";\nconst credential = {literal};"

    findings, context = _scan(source)

    hits = [finding for finding in findings if finding.extracted_value == _OPAQUE_TOKEN]
    # The same value in a credential assignment elsewhere is still reported (occurrence scope).
    assert hits and {hit.line for hit in hits} == {2}
    assert context.metadata["secret_suppression_counts"][counter] == 1


@pytest.mark.parametrize(
    "specifier",
    [
        "node:stream/" + _OPAQUE_TOKEN,
        _OPAQUE_TOKEN,
        "~" + _OPAQUE_TOKEN,
        "pkg/" + _OPAQUE_TOKEN + "+x",
    ],
)
def test_module_specifier_role_is_what_suppresses_the_specifier(specifier: str) -> None:
    literal = json.dumps(specifier)

    # Positive control: the same literal passed to an unknown function stays in the entropy lane.
    assert _potential_values(f"load({literal});")
    assert _potential_values(f"require({literal});") == set()
    assert _roles(f"require({literal});") == {specifier: SafeStringRole.MODULE_SPECIFIER}


@pytest.mark.parametrize(
    "template",
    [
        "const Symbol = registry; Symbol(VALUE);",
        "(function Symbol() { Symbol(VALUE); })();",
        "Symbol = custom; Symbol(VALUE);",
        "function run(Symbol) { return Symbol(VALUE); }",
        "obj.Symbol(VALUE);",
        "new Symbol(VALUE);",
        "Symbol[method](VALUE);",
        "with (scope) { Symbol(VALUE); }",
        "function load(require) { return require(VALUE); }",
        "const require = loader; require(VALUE);",
        "require = custom; require(VALUE);",
        "require.main(VALUE);",
        "obj.require(VALUE);",
    ],
)
def test_unproven_symbol_and_require_roles_keep_entropy(template: str) -> None:
    source = template.replace("VALUE", json.dumps(_OPAQUE_TOKEN))

    assert _OPAQUE_TOKEN in _potential_values(source)


@pytest.mark.parametrize("template", ["require(`VALUE`);", "Symbol(`VALUE`);"])
def test_template_arguments_get_no_role(template: str) -> None:
    assert _OPAQUE_TOKEN in _potential_values(template.replace("VALUE", _OPAQUE_TOKEN))


@pytest.mark.parametrize(
    "specifier",
    [
        "https://cdn.example/x/" + _OPAQUE_TOKEN,
        "//cdn.example/" + _OPAQUE_TOKEN,
        _OPAQUE_TOKEN + "?token=1",
        "lib/" + _OPAQUE_TOKEN + "&x",
        "has space " + _OPAQUE_TOKEN,
        "x" * 513,
    ],
)
def test_url_query_and_free_text_specifiers_get_no_role(specifier: str) -> None:
    roles = _roles(f"require({json.dumps(specifier)});")

    assert specifier not in roles


@pytest.mark.parametrize("description", ["has space " + _OPAQUE_TOKEN, _OPAQUE_TOKEN + "?x"])
def test_symbol_description_outside_the_name_grammar_gets_no_role(description: str) -> None:
    assert description not in _roles(f"Symbol({json.dumps(description)});")


@pytest.mark.parametrize("value", [FAKE_AWS_ACCESS_KEY, FAKE_STRIPE_LIVE])
@pytest.mark.parametrize("call", ["Symbol", "require"])
def test_provider_values_inside_public_roles_stay_reported(call: str, value: str) -> None:
    findings, _context = _scan(f"{call}({json.dumps(value)});")

    assert any(
        finding.extracted_value == value and finding.value_type != "potential_secret"
        for finding in findings
    )


def test_playwright_symbol_description_shape_is_suppressed_by_role() -> None:
    """Verbatim shape of the ws/utilsBundle export table that left ``kIsForOnEventAttribute``."""
    source = (
        "module.exports = {\n"
        '  kForOnEventAttribute: /* @__PURE__ */ Symbol("kIsForOnEventAttribute"),\n'
        '  kListener: Symbol("kListener")\n'
        "};"
    )
    control = source.replace("Symbol(", "describe(")

    assert _potential_values(control) == {"kIsForOnEventAttribute"}
    findings, context = _scan(source)
    assert [f for f in findings if f.value_type == "potential_secret"] == []
    assert context.metadata["secret_suppression_counts"]["safe_browser_api_name"] == 1


def test_aliasing_the_symbol_global_does_not_disprove_the_call() -> None:
    source = 'var S = Symbol; module.exports = { k: Symbol("kIsForOnEventAttribute") };'

    assert _potential_values(source) == set()
