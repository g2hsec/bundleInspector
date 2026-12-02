"""FIX-R3S2: a slot-typed composed credential is ONE finding, at the credential literal's occurrence.

FIX-R3S (R3-07) typed ``Authorization: `Bearer ${opaque}``` as ``auth_header`` at the template while the
literal ``const opaque="<tok>"`` kept its own ``potential_secret`` row: two findings for one credential,
and the typed one had lost the literal's individual source context
(``test_credential_source_context.py::test_composed_fields_keep_individual_literal_context``). A typed
composition whose credential is exactly one string literal now reports AT that literal (its entropy
row is the same occurrence), so it carries the literal's role; a variable holding the composition is
the same slot value as the inline spelling. A variable bound directly to the literal stays declared
use without promotion (``test_exact_declared_use_is_preserved_without_validity_promotion``). The token
is the shared synthetic ``TOKEN`` of the source-context tests.
"""

from __future__ import annotations

import pytest

from bundleInspector.config import Config
from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.engine import RuleEngine
from bundleInspector.storage.models import Category, Finding
from tests.test_rules.test_source_syntax_projection import TOKEN

_DECLARED = f'const opaque="{TOKEN}";'
_LITERAL_COLUMN = len("const opaque=")


def _secrets(source: str) -> list[Finding]:
    parsed = parse_js(source)
    assert parsed.success and not parsed.partial
    context = AnalysisContext(file_url="context.js", file_hash="source", source_content=source)
    ir = build_ir(parsed.ast, context.file_url, context.file_hash)
    engine = RuleEngine(Config().rules)
    engine.register_defaults()
    return [
        f for f in engine.analyze(ir, context)
        if f.category == Category.SECRET and f.extracted_value == TOKEN
    ]


@pytest.mark.parametrize(
    "source",
    [
        pytest.param(_DECLARED + "const options={authorization:`Bearer ${opaque}`};", id="template-const-substitution"),
        pytest.param(_DECLARED + 'const options={authorization:"Bearer "+opaque};', id="concat-variable"),
        pytest.param(
            _DECLARED + 'const header="Bearer "+opaque;const options={authorization:header};',
            id="header-held-in-variable",
        ),
        pytest.param(
            _DECLARED + 'const header=`Bearer ${opaque}`;fetch("/x",{headers:{Authorization:header}});',
            id="template-header-held-in-variable",
        ),
        pytest.param(
            _DECLARED + 'export const go=()=>fetch("/x",{headers:{Authorization:`Bearer ${opaque}`}});',
            id="per-call-options-template",
        ),
        pytest.param(
            _DECLARED + 'export const go=()=>fetch("/x",{headers:{Authorization:"Bearer "+opaque}});',
            id="per-call-options-concat",
        ),
    ],
)
def test_declared_credential_in_an_auth_composition_is_one_typed_finding_at_its_literal(source):
    (finding,) = _secrets(source)

    assert finding.value_type == "auth_header"
    assert (finding.evidence.line, finding.evidence.column) == (1, _LITERAL_COLUMN)
    assert finding.meaning.source_context_roles == ("authentication",)
    assert finding.metadata["matched_text"] == f"Bearer {TOKEN}"


def test_function_local_constant_is_reported_at_its_literal():
    source = f'export function go(){{const t="{TOKEN}";return fetch("/x",{{headers:{{Authorization:`Bearer ${{t}}`}}}})}}'

    (finding,) = _secrets(source)

    assert finding.value_type == "auth_header"
    assert finding.evidence.column == source.index(f'"{TOKEN}"')
    assert finding.meaning.source_context_roles == ("authentication",)


@pytest.mark.parametrize(
    ("source", "column"),
    [
        pytest.param(
            f'const options={{authorization:"Bearer "+"{TOKEN}"}};',
            len('const options={authorization:"Bearer "+'),
            id="concat-literal-parts",
        ),
        pytest.param(
            f'export const go=()=>fetch("/x",{{headers:{{Authorization:"Bearer "+"{TOKEN}"}}}});',
            len('export const go=()=>fetch("/x",{headers:{Authorization:"Bearer "+'),
            id="per-call-options-literal-parts",
        ),
        pytest.param(
            f"const options={{authorization:`Bearer {TOKEN}`}};",
            len("const options={authorization:"),
            id="template-without-substitution",
        ),
    ],
)
def test_literal_only_auth_composition_is_one_typed_finding(source, column):
    (finding,) = _secrets(source)

    assert finding.value_type == "auth_header"
    assert (finding.evidence.line, finding.evidence.column) == (1, column)


@pytest.mark.parametrize(
    "source",
    [
        pytest.param(f'const options={{authorization:"Bearer "+"{TOKEN}"}};', id="concat-literal-parts"),
        pytest.param(f'const options={{authorization:`Bearer ${{"{TOKEN}"}}`}};', id="substituted-literal"),
    ],
)
def test_credential_literal_of_a_literal_only_composition_keeps_its_role(source):
    (finding,) = _secrets(source)

    assert finding.evidence.column == source.index(f'"{TOKEN}"')
    assert finding.meaning.source_context_roles == ("authentication",)


def test_substitution_free_template_matches_the_plain_string_spelling():
    template = _secrets(f"const options={{authorization:`Bearer {TOKEN}`}};")
    plain = _secrets(f'const options={{authorization:"Bearer {TOKEN}"}};')

    # One literal holds scheme and credential; both spellings give the same single finding.
    assert [(f.value_type, f.severity, f.confidence, f.meaning.source_context_roles) for f in template] == [
        (f.value_type, f.severity, f.confidence, f.meaning.source_context_roles) for f in plain
    ]
    assert len(template) == 1


def test_template_bound_constant_is_reported_at_its_template():
    source = f'const opaque=`{TOKEN}`;const options={{authorization:`Bearer ${{opaque}}`}};'

    (finding,) = _secrets(source)

    assert finding.value_type == "auth_header"
    assert finding.evidence.column == _LITERAL_COLUMN


def test_one_literal_used_by_several_compositions_is_one_finding():
    source = (
        _DECLARED + 'export const a=()=>fetch("/a",{headers:{Authorization:`Bearer ${opaque}`}});'
        'export const b=()=>fetch("/b",{headers:{Authorization:"Bearer "+opaque}});'
    )

    (finding,) = _secrets(source)

    assert finding.value_type == "auth_header"
    assert finding.evidence.column == _LITERAL_COLUMN


def test_fallback_alternative_composition_is_reported_at_its_literal():
    (finding,) = _secrets(_DECLARED + "const options={authorization:env.T||`Bearer ${opaque}`};")

    assert finding.value_type == "auth_header"
    assert finding.evidence.column == _LITERAL_COLUMN
    assert finding.metadata["credential_slot"] == "authorization"


@pytest.mark.parametrize(
    ("name", "value_type"),
    [("apiKey", "api_key"), ("accessToken", "access_token"), ("password", "generic_secret")],
)
def test_literal_typed_by_its_own_name_keeps_that_type_and_stays_single(name, value_type):
    source = f'const {name}="{TOKEN}";fetch("/x",{{headers:{{Authorization:`Bearer ${{{name}}}`}}}});'

    (finding,) = _secrets(source)

    # The literal's own classification is the stronger evidence and is never demoted.
    assert finding.value_type == value_type
    assert "authentication" in finding.meaning.source_context_roles


@pytest.mark.parametrize(
    ("source", "role"),
    [
        pytest.param(_DECLARED + "const options={apiKey:`${opaque}`};", "api_key", id="api-key-template"),
        pytest.param(_DECLARED + 'const options={apiKey:""+opaque};', "api_key", id="api-key-concat"),
    ],
)
def test_other_typed_compositions_merge_with_their_literal_too(source, role):
    (finding,) = _secrets(source)

    assert finding.value_type == "api_key"
    assert finding.evidence.column == _LITERAL_COLUMN
    assert finding.meaning.source_context_roles == (role,)


@pytest.mark.parametrize(
    ("source", "roles"),
    [
        pytest.param(_DECLARED + "const options={authorization:opaque};", ("authentication",), id="bare-variable"),
        pytest.param(
            _DECLARED + 'let header="Bearer "+opaque;header=other;fetch("/x",{headers:{Authorization:header}});',
            (),
            id="rewritten-header-variable",
        ),
        pytest.param(_DECLARED + "const body=`_csrf=${opaque}&ordinary=1`;", ("csrf",), id="non-credential-slot"),
    ],
)
def test_declared_use_without_a_typed_composition_stays_untyped(source, roles):
    (finding,) = _secrets(source)

    assert finding.value_type == "potential_secret"
    assert finding.evidence.column == _LITERAL_COLUMN
    assert finding.meaning.source_context_roles == roles


def test_runtime_token_parameter_is_not_a_finding():
    assert _secrets('export const go=t=>fetch("/x",{headers:{Authorization:`Bearer ${t}`}});') == []


def test_shadowing_parameter_does_not_resolve_the_header_binding():
    source = (
        _DECLARED + 'const header="Bearer "+opaque;'
        "function call(header){return fetch(\"/x\",{headers:{Authorization:header}})}"
    )

    # The parameter is not the module binding: only the composition's own (non-credential) slot
    # `header` holds it, so the literal stays declared use.
    (finding,) = _secrets(source)
    assert finding.value_type == "potential_secret"
