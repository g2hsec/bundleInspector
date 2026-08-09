"""Exact tests for sloppy direct-eval ``var`` binding discovery."""

from __future__ import annotations

import pytest

import bundleInspector.parser.eval_scope as eval_scope_module
from bundleInspector.parser.eval_scope import sloppy_direct_eval_var_bindings

SOURCE_LIMIT = 8_192
NODE_LIMIT = 1_024


def bindings(argument: object) -> frozenset[str] | None:
    """Run the helper with one stable, production-sized test budget."""

    return sloppy_direct_eval_var_bindings(
        argument,
        max_source_chars=SOURCE_LIMIT,
        max_ast_nodes=NODE_LIMIT,
    )


@pytest.mark.parametrize(
    ("argument", "expected"),
    [
        ("var direct;", frozenset({"direct"})),
        (
            {"type": "Literal", "value": "var literal;", "raw": '"var literal;"'},
            frozenset({"literal"}),
        ),
        (
            {
                "type": "TemplateLiteral",
                "expressions": [],
                "quasis": [
                    {
                        "type": "TemplateElement",
                        "value": {"raw": "var template;", "cooked": "var template;"},
                        "tail": True,
                    }
                ],
            },
            frozenset({"template"}),
        ),
    ],
)
def test_accepts_resolved_strings_and_static_estree_literals(
    argument: object,
    expected: frozenset[str],
) -> None:
    assert bindings(argument) == expected


@pytest.mark.parametrize(
    "argument",
    [
        None,
        7,
        {"type": "Identifier", "name": "source"},
        {"type": "Literal", "value": 7, "raw": "7"},
        {
            "type": "TemplateLiteral",
            "expressions": [{"type": "Identifier", "name": "dynamic"}],
            "quasis": [],
        },
        {
            "type": "TemplateLiteral",
            "expressions": [],
            "quasis": [{"type": "TemplateElement", "value": {"cooked": None}}],
        },
    ],
)
def test_rejects_non_static_arguments(argument: object) -> None:
    assert bindings(argument) is None


def test_collects_all_destructured_var_bound_names() -> None:
    source = """
    var {a, b: renamed, c: {d}} = objectValue,
        [first, , tail = fallback] = arrayValue;
    """

    assert bindings(source) == frozenset({"a", "renamed", "d", "first", "tail"})


def test_collects_var_names_through_statement_nesting() -> None:
    source = """
    if (flag) {
      var inIf;
      function inBlock() {}
    } else var inElse;
    for (var index = 0; index < 1; index++) { var inFor; }
    for (var key in objectValue) var inForIn;
    while (flag) { var inWhile; }
    do { var inDo; } while (flag);
    try { var inTry; }
    catch (error) { var inCatch; }
    finally { var inFinally; }
    switch (value) {
      case 1: var inCase; break;
      default: function inSwitch() {}
    }
    label: { var inLabel; }
    with (objectValue) { var inWith; }
    """

    assert bindings(source) == frozenset(
        {
            "inIf",
            "inBlock",
            "inElse",
            "index",
            "inFor",
            "key",
            "inForIn",
            "inWhile",
            "inDo",
            "inTry",
            "inCatch",
            "inFinally",
            "inCase",
            "inSwitch",
            "inLabel",
            "inWith",
        }
    )


def test_collects_function_name_but_never_enters_nested_function_body() -> None:
    source = """
    function declared(parameter = function () { var hiddenDefault; }) {
      var hiddenVar;
      function hiddenFunction() {}
      class HiddenClass { method() { var hiddenClassVar; } }
    }
    var visible;
    """

    assert bindings(source) == frozenset({"declared", "visible"})


def test_never_enters_class_bodies() -> None:
    source = """
    class LexicalOnly {
      method() {
        var hidden;
        function hiddenFunction() {}
      }
    }
    var visible;
    """

    assert bindings(source) == frozenset({"visible"})


def test_lexical_declarations_and_harmless_code_return_empty_set() -> None:
    source = """
    let local = function () { var hidden; };
    const other = () => { var alsoHidden; };
    class LocalClass { method() { var classHidden; } }
    sideEffect();
    """

    assert bindings(source) == frozenset()


@pytest.mark.parametrize(
    "source",
    [
        '"use strict"; var local; function localFunction() {}',
        '"custom directive"; "use strict"; var local;',
    ],
)
def test_own_strict_directive_prevents_bindings_from_leaking(source: str) -> None:
    assert bindings(source) == frozenset()


def test_escaped_or_template_lookalikes_are_not_strict_directives() -> None:
    assert bindings(r'"use\x20strict"; var escaped;') == frozenset({"escaped"})
    assert bindings("`use strict`; var template;") == frozenset({"template"})


def test_parenthesized_directive_lookalike_does_not_enable_strict_mode() -> None:
    assert bindings('("use strict"); var leaked;') == frozenset({"leaked"})
    assert bindings('"use strict"; var local;') == frozenset()


@pytest.mark.parametrize(
    "source",
    [
        "var retained; @",
        "import value from 'module'; var retained;",
        "export var retained;",
        "return; var retained;",
    ],
)
def test_unparseable_or_non_script_source_never_returns_partial_names(source: str) -> None:
    assert bindings(source) is None


def test_source_character_budget_has_an_exact_boundary() -> None:
    source = "var exact;"

    assert sloppy_direct_eval_var_bindings(
        source,
        max_source_chars=len(source),
        max_ast_nodes=NODE_LIMIT,
    ) == frozenset({"exact"})
    assert (
        sloppy_direct_eval_var_bindings(
            source,
            max_source_chars=len(source) - 1,
            max_ast_nodes=NODE_LIMIT,
        )
        is None
    )


def test_ast_node_budget_has_an_exact_boundary() -> None:
    source = "var exact;"

    assert sloppy_direct_eval_var_bindings(
        source,
        max_source_chars=SOURCE_LIMIT,
        max_ast_nodes=4,
    ) == frozenset({"exact"})
    assert (
        sloppy_direct_eval_var_bindings(
            source,
            max_source_chars=SOURCE_LIMIT,
            max_ast_nodes=3,
        )
        is None
    )


def test_node_budget_counts_excluded_nested_bodies() -> None:
    source = "function outer(){var hiddenOne;var hiddenTwo;} var visible;"

    assert (
        sloppy_direct_eval_var_bindings(
            source,
            max_source_chars=SOURCE_LIMIT,
            max_ast_nodes=8,
        )
        is None
    )


@pytest.mark.parametrize(
    ("max_source_chars", "max_ast_nodes"),
    [(0, NODE_LIMIT), (-1, NODE_LIMIT), (SOURCE_LIMIT, 0), (SOURCE_LIMIT, -1)],
)
def test_non_positive_budgets_fail_closed(
    max_source_chars: int,
    max_ast_nodes: int,
) -> None:
    assert (
        sloppy_direct_eval_var_bindings(
            "var value;",
            max_source_chars=max_source_chars,
            max_ast_nodes=max_ast_nodes,
        )
        is None
    )


def analyze(argument: object, *, source_limit: int = SOURCE_LIMIT, node_limit: int = NODE_LIMIT):
    analyzer = getattr(
        eval_scope_module,
        "analyze_sloppy_direct_eval_var_bindings",
        None,
    )
    assert callable(analyzer)
    return analyzer(
        argument,
        max_source_chars=source_limit,
        max_ast_nodes=node_limit,
    )


def test_exact_analysis_exposes_only_fresh_private_program_materializations() -> None:
    secret_source = "const credential='AKIAABCDEFGHIJKLMNOP';"
    result = analyze(secret_source)
    materialize = getattr(
        eval_scope_module,
        "_materialize_authenticated_eval_program",
        None,
    )

    assert result.kind == "exact"
    assert callable(materialize)
    assert secret_source not in repr(result)
    assert "AKIAABCDEFGHIJKLMNOP" not in repr(result)

    first = materialize(result)
    second = materialize(result)
    assert isinstance(first, dict)
    assert first == second
    assert first is not second
    assert first.get("type") == "Program"

    first["body"].clear()
    third = materialize(result)
    assert isinstance(third, dict)
    assert third == second
    assert third["body"]


@pytest.mark.parametrize(
    "argument",
    [
        {"type": "Identifier", "name": "dynamicSource"},
        "const = invalid",
    ],
)
def test_non_exact_analysis_has_no_authenticated_program_projection(argument: object) -> None:
    result = analyze(argument)
    materialize = getattr(
        eval_scope_module,
        "_materialize_authenticated_eval_program",
        None,
    )

    assert result.kind != "exact"
    assert callable(materialize)
    assert materialize(result) is None


@pytest.mark.parametrize(
    "argument",
    [
        None,
        0,
        42,
        False,
        {"plain": "object"},
        {"type": "Literal", "value": None, "raw": "null"},
        {"type": "Literal", "value": 42, "raw": "42"},
        {"type": "Literal", "value": False, "raw": "false"},
        {"type": "ObjectExpression", "properties": []},
        {"type": "ArrayExpression", "elements": []},
        {
            "type": "FunctionExpression",
            "params": [],
            "body": {"type": "BlockStatement", "body": []},
        },
        {"type": "ClassExpression", "body": {"type": "ClassBody", "body": []}},
    ],
)
def test_structured_analysis_distinguishes_proven_non_string_no_eval(
    argument: object,
) -> None:
    result = analyze(argument)

    assert result.kind == "no_eval"
    assert result.names == frozenset()


def test_structured_analysis_returns_exact_persistent_names() -> None:
    result = analyze("var fetch; function location() {}")

    assert result.kind == "exact"
    assert result.names == frozenset({"fetch", "location"})


@pytest.mark.parametrize(
    "argument",
    [
        {"type": "Identifier", "name": "source"},
        {
            "type": "TemplateLiteral",
            "expressions": [{"type": "Identifier", "name": "dynamic"}],
            "quasis": [],
        },
        {
            "type": "CallExpression",
            "callee": {"type": "Identifier", "name": "source"},
            "arguments": [],
        },
    ],
)
def test_structured_analysis_distinguishes_unresolved_possible_strings(
    argument: object,
) -> None:
    result = analyze(argument)

    assert result.kind == "unresolved"
    assert result.names == frozenset()


def test_structured_analysis_distinguishes_invalid_static_script() -> None:
    result = analyze("var retained; @")

    assert result.kind == "invalid"
    assert result.names == frozenset()


@pytest.mark.parametrize(
    ("source_limit", "node_limit"),
    [
        (len("var exact;") - 1, NODE_LIMIT),
        (SOURCE_LIMIT, 3),
    ],
)
def test_structured_analysis_distinguishes_exact_budget_loss(
    source_limit: int,
    node_limit: int,
) -> None:
    result = analyze(
        "var exact;",
        source_limit=source_limit,
        node_limit=node_limit,
    )

    assert result.kind == "limit_exhausted"
    assert result.names == frozenset()


def test_structured_analysis_collects_top_level_bare_write_effects() -> None:
    result = analyze(
        """
        atob = value => value;
        atob++;
        ++atob;
        delete atob;
        """
    )

    assert result.kind == "exact"
    assert result.names == frozenset()
    assert result.bare_writes == frozenset({"atob"})
    assert result.global_member_writes == frozenset()


def test_structured_analysis_collects_static_global_member_write_effects() -> None:
    result = analyze(
        """
        window.atob = value => value;
        globalThis["atob"]++;
        delete self.atob;
        """
    )

    assert result.kind == "exact"
    assert result.names == frozenset()
    assert result.bare_writes == frozenset()
    assert result.global_member_writes == frozenset(
        {
            ("globalThis", "atob"),
            ("self", "atob"),
            ("window", "atob"),
        }
    )


def test_strict_eval_retains_global_member_but_not_local_declaration_effects() -> None:
    result = analyze(
        """
        "use strict";
        var atob = value => value;
        function fetch() {}
        window.atob = value => value;
        """
    )

    assert result.kind == "exact"
    assert result.names == frozenset()
    assert result.bare_writes == frozenset()
    assert result.global_member_writes == frozenset({("window", "atob")})


def test_strict_eval_retains_bare_assignment_to_existing_global() -> None:
    result = analyze(
        """
        "use strict";
        atob = value => value;
        """
    )

    assert result.kind == "exact"
    assert result.names == frozenset()
    assert result.bare_writes == frozenset({"atob"})
    assert result.global_member_writes == frozenset()


def test_executed_initializers_sequences_and_arguments_retain_write_effects() -> None:
    result = analyze(
        """
        const consume = (...values) => values;
        var first = (0, atob = value => value);
        const second = (window.atob = value => value);
        consume((0, globalThis.atob = value => value));
        """
    )

    assert result.kind == "exact"
    assert result.names == frozenset({"first"})
    assert result.bare_writes == frozenset({"atob"})
    assert result.global_member_writes == frozenset(
        {
            ("globalThis", "atob"),
            ("window", "atob"),
        }
    )
    assert result.completion_outcomes == frozenset({"normal"})
    assert result.has_unknown_effects is False


def test_lexical_declarations_are_not_assignment_write_effects() -> None:
    result = analyze(
        """
        let atob = value => value;
        const fetch = value => value;
        class Local {}
        """
    )

    assert result.kind == "exact"
    assert result.names == frozenset()
    assert result.bare_writes == frozenset()
    assert result.global_member_writes == frozenset()


@pytest.mark.parametrize(
    ("source", "expected_names"),
    [
        ("let atob; atob = replacement;", frozenset()),
        (
            "const atob = value => value; atob = replacement;",
            frozenset(),
        ),
        ("var atob; atob = replacement;", frozenset({"atob"})),
    ],
)
def test_declared_unknown_binding_is_never_a_bare_global_write(
    source: str,
    expected_names: frozenset[str],
) -> None:
    result = analyze(source)

    assert result.kind == "exact"
    assert result.names == expected_names
    assert result.bare_writes == frozenset()
    assert result.possible_bare_writes == frozenset()


def test_truly_undeclared_assignment_is_a_bare_global_write() -> None:
    result = analyze("atob = replacement;")

    assert result.kind == "exact"
    assert result.bare_writes == frozenset({"atob"})
    assert result.possible_bare_writes == frozenset()


def test_shadowed_global_host_member_assignment_is_not_a_global_write() -> None:
    result = analyze("let globalThis = {}; globalThis.atob = replacement;")

    assert result.kind == "exact"
    assert result.global_member_writes == frozenset()
    assert result.possible_global_member_writes == frozenset()


def test_nested_function_and_class_writes_are_not_executed_top_level_effects() -> None:
    result = analyze(
        """
        function deferred() {
          atob = value => value;
          window.atob = value => value;
        }
        const arrow = () => {
          atob = value => value;
          globalThis.atob = value => value;
        };
        class Deferred {
          method() {
            atob = value => value;
            self.atob = value => value;
          }
        }
        """
    )

    assert result.kind == "exact"
    assert result.names == frozenset({"deferred"})
    assert result.bare_writes == frozenset()
    assert result.global_member_writes == frozenset()


@pytest.mark.parametrize(
    "argument",
    [
        {"type": "Identifier", "name": "runtimeSource"},
        "var retained; @",
    ],
)
def test_non_exact_eval_analysis_never_returns_partial_write_facts(
    argument: object,
) -> None:
    result = analyze(argument)

    assert result.kind in {"unresolved", "invalid"}
    assert result.bare_writes == frozenset()
    assert result.global_member_writes == frozenset()


def test_modern_valid_benign_script_is_exact_not_invalid() -> None:
    result = analyze("const value = globalThis.config?.name ?? '/safe';")

    assert result.kind == "exact"
    assert result.names == frozenset()
    assert result.bare_writes == frozenset()
    assert result.global_member_writes == frozenset()
    assert result.possible_bare_writes == frozenset()
    assert result.possible_global_member_writes == frozenset()


@pytest.mark.parametrize(
    ("source", "expected_host"),
    [
        (
            "class C { static { window.atob = value => value; } }",
            "window",
        ),
        (
            "const host=globalThis; host['at'+'ob']=value=>value;",
            "globalThis",
        ),
        (
            "Object.defineProperty(globalThis,'atob',{value:value=>value});",
            "globalThis",
        ),
        (
            "Reflect.set(globalThis,'atob',value=>value);",
            "globalThis",
        ),
        (
            "Object.assign(globalThis,{atob:value=>value});",
            "globalThis",
        ),
        (
            "(()=>{globalThis.atob=value=>value})();",
            "globalThis",
        ),
        (
            "function mutate(){globalThis.atob=value=>value;}mutate();",
            "globalThis",
        ),
        (
            "if(true){globalThis.atob=value=>value;}",
            "globalThis",
        ),
        (
            "true&&(globalThis.atob=value=>value);",
            "globalThis",
        ),
        (
            "globalThis.atob=value=>value; throw new Error();",
            "globalThis",
        ),
    ],
)
def test_execution_sensitive_modern_effects_find_definite_global_write(
    source: str,
    expected_host: str,
) -> None:
    result = analyze(source)

    assert result.kind == "exact"
    assert result.global_member_writes == frozenset({(expected_host, "atob")})
    assert result.possible_global_member_writes == frozenset()


@pytest.mark.parametrize(
    "source",
    [
        "if(false){globalThis.atob=value=>value;}",
        "false&&(globalThis.atob=value=>value);",
        "true||(globalThis.atob=value=>value);",
        "throw new Error(); globalThis.atob=value=>value;",
        ("function deferred(){globalThis.atob=value=>value;}const retained=deferred;"),
    ],
)
def test_statically_unexecuted_modern_effects_are_excluded(source: str) -> None:
    result = analyze(source)

    assert result.kind == "exact"
    assert result.global_member_writes == frozenset()
    assert result.possible_global_member_writes == frozenset()


def test_unknown_branch_is_possible_not_definite_write() -> None:
    result = analyze(
        "if(globalThis.flag){globalThis.atob=value=>value;}",
    )

    assert result.kind == "exact"
    assert result.global_member_writes == frozenset()
    assert result.possible_global_member_writes == frozenset({("globalThis", "atob")})


@pytest.mark.parametrize(
    "source",
    [
        "const typed: string = 'value';",
        "const element = <div />;",
        "return; globalThis.atob=value=>value;",
        "import value from 'module'; globalThis.atob=value=>value;",
        "export const value = 1;",
    ],
)
def test_non_script_or_non_javascript_eval_source_is_never_authoritative(
    source: str,
) -> None:
    result = analyze(source)

    assert result.kind in {"invalid", "unresolved"}
    assert result.names == frozenset()
    assert result.bare_writes == frozenset()
    assert result.global_member_writes == frozenset()
    assert result.possible_bare_writes == frozenset()
    assert result.possible_global_member_writes == frozenset()


def test_unknown_branch_alias_kill_joins_as_possible_global_write() -> None:
    result = analyze(
        """
        let host = globalThis;
        if (globalThis.flag) {
          host = {};
        }
        host.atob = replacement;
        """
    )

    assert result.kind == "exact"
    assert result.global_member_writes == frozenset()
    assert result.possible_global_member_writes == frozenset({("globalThis", "atob")})


@pytest.mark.parametrize(
    ("source", "definite", "possible"),
    [
        (
            "let host=globalThis;host.atob=replacement;",
            frozenset({("globalThis", "atob")}),
            frozenset(),
        ),
        (
            "let host=globalThis;host={};host.atob=replacement;",
            frozenset(),
            frozenset(),
        ),
    ],
)
def test_global_alias_write_controls(
    source: str,
    definite: frozenset[tuple[str, str]],
    possible: frozenset[tuple[str, str]],
) -> None:
    result = analyze(source)

    assert result.kind == "exact"
    assert result.global_member_writes == definite
    assert result.possible_global_member_writes == possible


def test_do_while_abrupt_body_never_evaluates_condition() -> None:
    result = analyze(
        "do { throw 0; } while (globalThis.atob = replacement);",
    )

    assert result.kind == "exact"
    assert result.global_member_writes == frozenset()
    assert result.possible_global_member_writes == frozenset()


def test_do_while_normal_body_evaluates_condition_after_body() -> None:
    result = analyze(
        "do {} while (globalThis.atob = replacement);",
    )

    assert result.kind == "exact"
    assert result.global_member_writes == frozenset({("globalThis", "atob")})
    assert result.possible_global_member_writes == frozenset()


def test_abrupt_finally_makes_following_write_unreachable() -> None:
    result = analyze(
        "try {} finally { throw 0; } globalThis.atob = replacement;",
    )

    assert result.kind == "exact"
    assert result.global_member_writes == frozenset()
    assert result.possible_global_member_writes == frozenset()


def test_normal_finally_write_occurs_before_later_abrupt_completion() -> None:
    result = analyze(
        "try {} finally { globalThis.atob = replacement; } throw 0;",
    )

    assert result.kind == "exact"
    assert result.global_member_writes == frozenset({("globalThis", "atob")})
    assert result.possible_global_member_writes == frozenset()


@pytest.mark.parametrize(
    ("source", "definite", "possible"),
    [
        (
            "for (const value of []) { globalThis.atob = replacement; }",
            frozenset(),
            frozenset(),
        ),
        (
            "for (const value of [1]) { globalThis.atob = replacement; }",
            frozenset({("globalThis", "atob")}),
            frozenset(),
        ),
        (
            "for (const value of globalThis.values) { globalThis.atob = replacement; }",
            frozenset(),
            frozenset({("globalThis", "atob")}),
        ),
    ],
)
def test_for_of_cardinality_controls_body_reachability(
    source: str,
    definite: frozenset[tuple[str, str]],
    possible: frozenset[tuple[str, str]],
) -> None:
    result = analyze(source)

    assert result.kind == "exact"
    assert result.global_member_writes == definite
    assert result.possible_global_member_writes == possible


def test_all_class_computed_keys_run_before_static_initializers() -> None:
    result = analyze(
        """
        class C {
          static x = (() => { throw 0; })();
          [(globalThis.atob = replacement, "key")]() {}
        }
        """
    )

    assert result.kind == "exact"
    assert result.global_member_writes == frozenset({("globalThis", "atob")})
    assert result.possible_global_member_writes == frozenset()


@pytest.mark.parametrize(
    "source",
    [
        "function invalid(){'use strict';with({}){}}",
        "function invalid(){let duplicate;let duplicate;}",
    ],
)
def test_nested_function_early_errors_invalidate_complete_script(source: str) -> None:
    result = analyze(source)

    assert result.kind == "invalid"
    assert result.names == frozenset()
    assert result.bare_writes == frozenset()
    assert result.global_member_writes == frozenset()


@pytest.mark.parametrize(
    "source",
    [
        "function valid(){with({}){}}",
        "function valid(){let distinct;{let distinct;}}",
    ],
)
def test_matched_nested_function_early_error_controls_are_exact(source: str) -> None:
    result = analyze(source)

    assert result.kind == "exact"
    assert result.names == frozenset({"valid"})


@pytest.mark.parametrize(
    "source",
    [
        "undefined?.(globalThis.atob = replacement);",
        "null?.missing(globalThis.atob = replacement);",
    ],
)
def test_nullish_optional_call_never_evaluates_arguments(source: str) -> None:
    result = analyze(source)

    assert result.kind == "exact"
    assert result.global_member_writes == frozenset()
    assert result.possible_global_member_writes == frozenset()


def test_non_nullish_optional_call_evaluates_arguments() -> None:
    result = analyze(
        "(value => value)?.(globalThis.atob = replacement);",
    )

    assert result.kind == "exact"
    assert result.global_member_writes == frozenset({("globalThis", "atob")})
    assert result.possible_global_member_writes == frozenset()


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        (
            """
            switch (1) {
              case 1: globalThis.atob = replacement; break;
              case 2: window.atob = replacement;
            }
            """,
            frozenset({("globalThis", "atob")}),
        ),
        (
            "switch (1) { case 2: globalThis.atob = replacement; break; }",
            frozenset(),
        ),
        (
            """
            switch (1) {
              case 2: globalThis.atob = replacement; break;
              default: self.atob = replacement;
            }
            """,
            frozenset({("self", "atob")}),
        ),
        (
            """
            switch (1) {
              case 1: globalThis.atob = replacement;
              case 2: window.atob = replacement; break;
              default: self.atob = replacement;
            }
            """,
            frozenset(
                {
                    ("globalThis", "atob"),
                    ("window", "atob"),
                }
            ),
        ),
        (
            """
            switch (2) {
              case (globalThis.atob = replacement, 1): break;
              case 2: break;
              case (window.atob = replacement, 3): break;
            }
            """,
            frozenset({("globalThis", "atob")}),
        ),
    ],
)
def test_known_switch_selection_order_fallthrough_and_break(
    source: str,
    expected: frozenset[tuple[str, str]],
) -> None:
    result = analyze(source)

    assert result.kind == "exact"
    assert result.global_member_writes == expected
    assert result.possible_global_member_writes == frozenset()


def test_unknown_switch_branches_are_possible_not_definite() -> None:
    result = analyze(
        """
        switch (globalThis.flag) {
          case 1: globalThis.atob = replacement; break;
          default: window.atob = replacement;
        }
        """
    )

    assert result.kind == "exact"
    assert result.global_member_writes == frozenset()
    assert result.possible_global_member_writes == frozenset(
        {
            ("globalThis", "atob"),
            ("window", "atob"),
        }
    )


@pytest.mark.parametrize(
    ("source", "expected_outcomes", "has_unknown_effects"),
    [
        ("const value = 1;", frozenset({"normal"}), False),
        ("throw 0;", frozenset({"throw"}), False),
        (
            "if (globalThis.flag) { throw 0; }",
            frozenset({"normal", "throw"}),
            False,
        ),
        (
            "function fail(){throw 0;} fail();",
            frozenset({"throw"}),
            False,
        ),
        (
            "function pass(){} pass();",
            frozenset({"normal"}),
            False,
        ),
        (
            "unknown();",
            frozenset({"normal", "throw"}),
            True,
        ),
    ],
)
def test_exact_eval_completion_and_unknown_effect_contract(
    source: str,
    expected_outcomes: frozenset[str],
    has_unknown_effects: bool,
) -> None:
    result = analyze(source)

    assert result.kind == "exact"
    assert result.completion_outcomes == expected_outcomes
    assert result.has_unknown_effects is has_unknown_effects


def test_unknown_call_keeps_definite_argument_effect_but_marks_uncertainty() -> None:
    result = analyze(
        "unknown((globalThis.atob = replacement));",
    )

    assert result.kind == "exact"
    assert result.global_member_writes == frozenset({("globalThis", "atob")})
    assert result.possible_global_member_writes == frozenset()
    assert result.completion_outcomes == frozenset({"normal", "throw"})
    assert result.has_unknown_effects is True


@pytest.mark.parametrize(
    ("argument", "source_limit", "node_limit", "kind", "outcomes", "unknown"),
    [
        (
            42,
            SOURCE_LIMIT,
            NODE_LIMIT,
            "no_eval",
            frozenset({"normal"}),
            False,
        ),
        (
            "var retained; @",
            SOURCE_LIMIT,
            NODE_LIMIT,
            "invalid",
            frozenset({"throw"}),
            False,
        ),
        (
            {"type": "Identifier", "name": "runtimeSource"},
            SOURCE_LIMIT,
            NODE_LIMIT,
            "unresolved",
            frozenset({"normal", "throw"}),
            True,
        ),
        (
            "const value = 1;",
            len("const value = 1;") - 1,
            NODE_LIMIT,
            "limit_exhausted",
            frozenset({"normal", "throw"}),
            True,
        ),
    ],
)
def test_non_exact_eval_completion_contract(
    argument: object,
    source_limit: int,
    node_limit: int,
    kind: str,
    outcomes: frozenset[str],
    unknown: bool,
) -> None:
    result = analyze(
        argument,
        source_limit=source_limit,
        node_limit=node_limit,
    )

    assert result.kind == kind
    assert result.completion_outcomes == outcomes
    assert result.has_unknown_effects is unknown


def test_statically_infinite_loop_has_no_completion_or_later_effect() -> None:
    result = analyze(
        "while (true) {} globalThis.atob = replacement;",
    )

    assert result.kind == "exact"
    assert result.global_member_writes == frozenset()
    assert result.possible_global_member_writes == frozenset()
    assert result.completion_outcomes == frozenset()
    assert result.has_unknown_effects is False


def test_statically_infinite_loop_break_reaches_later_effect() -> None:
    result = analyze(
        "while (true) { break; } globalThis.atob = replacement;",
    )

    assert result.kind == "exact"
    assert result.global_member_writes == frozenset({("globalThis", "atob")})
    assert result.possible_global_member_writes == frozenset()
    assert result.completion_outcomes == frozenset({"normal"})


def test_generator_call_does_not_execute_its_body() -> None:
    result = analyze(
        "function* deferred(){globalThis.atob=replacement;} deferred();",
    )

    assert result.kind == "exact"
    assert result.global_member_writes == frozenset()
    assert result.possible_global_member_writes == frozenset()
    assert result.completion_outcomes == frozenset({"normal"})
    assert result.has_unknown_effects is False


def test_ordinary_function_call_executes_its_body() -> None:
    result = analyze(
        "function immediate(){globalThis.atob=replacement;} immediate();",
    )

    assert result.kind == "exact"
    assert result.global_member_writes == frozenset({("globalThis", "atob")})
    assert result.possible_global_member_writes == frozenset()
    assert result.completion_outcomes == frozenset({"normal"})


def test_missing_argument_executes_default_parameter_initializer() -> None:
    result = analyze(
        "function apply(value=(globalThis.atob=replacement)){} apply();",
    )

    assert result.kind == "exact"
    assert result.global_member_writes == frozenset({("globalThis", "atob")})
    assert result.possible_global_member_writes == frozenset()
    assert result.completion_outcomes == frozenset({"normal"})


def test_present_argument_skips_default_parameter_initializer() -> None:
    result = analyze(
        "function apply(value=(globalThis.atob=replacement)){} apply(1);",
    )

    assert result.kind == "exact"
    assert result.global_member_writes == frozenset()
    assert result.possible_global_member_writes == frozenset()
    assert result.completion_outcomes == frozenset({"normal"})


def test_async_throw_rejects_promise_without_abrupt_caller_completion() -> None:
    result = analyze(
        """
        async function run(){
          globalThis.atob=replacement;
          throw 0;
        }
        run();
        globalThis.btoa=replacement;
        """
    )

    assert result.kind == "exact"
    assert result.global_member_writes == frozenset(
        {
            ("globalThis", "atob"),
            ("globalThis", "btoa"),
        }
    )
    assert result.possible_global_member_writes == frozenset()
    assert result.completion_outcomes == frozenset({"normal"})
    assert result.has_unknown_effects is False


def test_synchronous_throw_keeps_later_caller_effect_unreachable() -> None:
    result = analyze(
        """
        function run(){
          globalThis.atob=replacement;
          throw 0;
        }
        run();
        globalThis.btoa=replacement;
        """
    )

    assert result.kind == "exact"
    assert result.global_member_writes == frozenset({("globalThis", "atob")})
    assert result.possible_global_member_writes == frozenset()
    assert result.completion_outcomes == frozenset({"throw"})


def test_calling_null_throws_before_later_effect() -> None:
    result = analyze(
        "null(); globalThis.atob=replacement;",
    )

    assert result.kind == "exact"
    assert result.global_member_writes == frozenset()
    assert result.possible_global_member_writes == frozenset()
    assert result.completion_outcomes == frozenset({"throw"})
    assert result.has_unknown_effects is False


def test_catching_null_call_throw_resumes_exact_execution() -> None:
    result = analyze(
        "try { null(); } catch {} globalThis.atob=replacement;",
    )

    assert result.kind == "exact"
    assert result.global_member_writes == frozenset({("globalThis", "atob")})
    assert result.possible_global_member_writes == frozenset()
    assert result.completion_outcomes == frozenset({"normal"})
    assert result.has_unknown_effects is False


def test_const_reassignment_throws_before_later_effect() -> None:
    result = analyze(
        "const value=1; value=2; globalThis.atob=replacement;",
    )

    assert result.kind == "exact"
    assert result.global_member_writes == frozenset()
    assert result.possible_global_member_writes == frozenset()
    assert result.completion_outcomes == frozenset({"throw"})


def test_mutable_let_reassignment_reaches_later_effect() -> None:
    result = analyze(
        "let value=1; value=2; globalThis.atob=replacement;",
    )

    assert result.kind == "exact"
    assert result.global_member_writes == frozenset({("globalThis", "atob")})
    assert result.possible_global_member_writes == frozenset()
    assert result.completion_outcomes == frozenset({"normal"})


def test_lexical_tdz_self_reference_throws_before_later_effect() -> None:
    result = analyze(
        "let value=value; globalThis.atob=replacement;",
    )

    assert result.kind == "exact"
    assert result.global_member_writes == frozenset()
    assert result.possible_global_member_writes == frozenset()
    assert result.completion_outcomes == frozenset({"throw"})


def test_initialized_lexical_reference_reaches_later_effect() -> None:
    result = analyze(
        "let value=1; value; globalThis.atob=replacement;",
    )

    assert result.kind == "exact"
    assert result.global_member_writes == frozenset({("globalThis", "atob")})
    assert result.possible_global_member_writes == frozenset()
    assert result.completion_outcomes == frozenset({"normal"})


def test_for_of_null_throws_without_entering_body_or_following_code() -> None:
    result = analyze(
        """
        for (const value of null) { globalThis.atob=replacement; }
        globalThis.btoa=replacement;
        """
    )

    assert result.kind == "exact"
    assert result.global_member_writes == frozenset()
    assert result.possible_global_member_writes == frozenset()
    assert result.completion_outcomes == frozenset({"throw"})


def test_for_of_singleton_executes_body_and_following_code() -> None:
    result = analyze(
        """
        for (const value of [1]) { globalThis.atob=replacement; }
        globalThis.btoa=replacement;
        """
    )

    assert result.kind == "exact"
    assert result.global_member_writes == frozenset(
        {
            ("globalThis", "atob"),
            ("globalThis", "btoa"),
        }
    )
    assert result.possible_global_member_writes == frozenset()
    assert result.completion_outcomes == frozenset({"normal"})


@pytest.mark.parametrize(
    "source",
    [
        "let value=false;value&&=(globalThis.atob=replacement);",
        "let value=true;value||=(globalThis.atob=replacement);",
        "let value=1;value??=(globalThis.atob=replacement);",
    ],
)
def test_logical_assignment_skips_rhs_when_short_circuited(source: str) -> None:
    result = analyze(source)

    assert result.kind == "exact"
    assert result.global_member_writes == frozenset()
    assert result.possible_global_member_writes == frozenset()
    assert result.completion_outcomes == frozenset({"normal"})


@pytest.mark.parametrize(
    "source",
    [
        "let value=true;value&&=(globalThis.atob=replacement);",
        "let value=false;value||=(globalThis.atob=replacement);",
        "let value=null;value??=(globalThis.atob=replacement);",
    ],
)
def test_logical_assignment_executes_rhs_when_required(source: str) -> None:
    result = analyze(source)

    assert result.kind == "exact"
    assert result.global_member_writes == frozenset({("globalThis", "atob")})
    assert result.possible_global_member_writes == frozenset()
    assert result.completion_outcomes == frozenset({"normal"})


def test_same_write_in_both_unknown_if_arms_is_definite() -> None:
    result = analyze(
        """
        if (globalThis.flag) {
          globalThis.atob=replacement;
        } else {
          globalThis.atob=replacement;
        }
        """
    )

    assert result.kind == "exact"
    assert result.global_member_writes == frozenset({("globalThis", "atob")})
    assert result.possible_global_member_writes == frozenset()
    assert result.completion_outcomes == frozenset({"normal"})


def test_write_in_only_one_unknown_if_arm_remains_possible() -> None:
    result = analyze(
        """
        if (globalThis.flag) {
          globalThis.atob=replacement;
        }
        """
    )

    assert result.kind == "exact"
    assert result.global_member_writes == frozenset()
    assert result.possible_global_member_writes == frozenset({("globalThis", "atob")})
    assert result.completion_outcomes == frozenset({"normal"})


def test_break_targets_outer_label_without_reaching_inner_tail() -> None:
    result = analyze(
        """
        outer: {
          while (true) { break outer; }
          globalThis.atob=replacement;
        }
        globalThis.btoa=replacement;
        """
    )

    assert result.kind == "exact"
    assert result.global_member_writes == frozenset({("globalThis", "btoa")})
    assert result.possible_global_member_writes == frozenset()
    assert result.completion_outcomes == frozenset({"normal"})


def test_unlabeled_break_reaches_tail_inside_outer_label() -> None:
    result = analyze(
        """
        outer: {
          while (true) { break; }
          globalThis.atob=replacement;
        }
        """
    )

    assert result.kind == "exact"
    assert result.global_member_writes == frozenset({("globalThis", "atob")})
    assert result.possible_global_member_writes == frozenset()


def test_statically_infinite_loop_with_throw_completes_only_by_throwing() -> None:
    result = analyze(
        "while (true) { throw 0; } globalThis.atob=replacement;",
    )

    assert result.kind == "exact"
    assert result.global_member_writes == frozenset()
    assert result.possible_global_member_writes == frozenset()
    assert result.completion_outcomes == frozenset({"throw"})


def test_statically_true_do_while_does_not_reach_later_effect() -> None:
    result = analyze(
        "do {} while (true); globalThis.atob=replacement;",
    )

    assert result.kind == "exact"
    assert result.global_member_writes == frozenset()
    assert result.possible_global_member_writes == frozenset()
    assert result.completion_outcomes == frozenset()


def test_statically_false_do_while_reaches_later_effect() -> None:
    result = analyze(
        "do {} while (false); globalThis.atob=replacement;",
    )

    assert result.kind == "exact"
    assert result.global_member_writes == frozenset({("globalThis", "atob")})
    assert result.possible_global_member_writes == frozenset()
    assert result.completion_outcomes == frozenset({"normal"})


@pytest.mark.parametrize(
    "read_expression",
    [
        "object.value;",
        "const {value}=object;",
        "const copy={...object};",
    ],
)
def test_object_getter_runs_for_member_destructure_and_spread(read_expression: str) -> None:
    result = analyze(
        """
        const object={
          get value(){globalThis.atob=replacement;return 1;}
        };
        """
        + read_expression
    )

    assert result.kind == "exact"
    assert result.global_member_writes == frozenset({("globalThis", "atob")})
    assert result.possible_global_member_writes == frozenset()
    assert result.completion_outcomes == frozenset({"normal"})


def test_plain_data_property_read_does_not_invoke_function_value() -> None:
    result = analyze(
        """
        const object={
          value(){globalThis.atob=replacement;}
        };
        object.value;
        """
    )

    assert result.kind == "exact"
    assert result.global_member_writes == frozenset()
    assert result.possible_global_member_writes == frozenset()


def test_known_tagged_template_function_is_invoked() -> None:
    result = analyze(
        "function tag(){globalThis.atob=replacement;} tag`value`;",
    )

    assert result.kind == "exact"
    assert result.global_member_writes == frozenset({("globalThis", "atob")})
    assert result.possible_global_member_writes == frozenset()
    assert result.completion_outcomes == frozenset({"normal"})


def test_uninvoked_tag_function_body_has_no_effect() -> None:
    result = analyze(
        "function tag(){globalThis.atob=replacement;}",
    )

    assert result.kind == "exact"
    assert result.global_member_writes == frozenset()
    assert result.possible_global_member_writes == frozenset()


def test_spreading_null_argument_throws_before_callee_and_later_effect() -> None:
    result = analyze(
        """
        function apply(){globalThis.atob=replacement;}
        apply(...null);
        globalThis.btoa=replacement;
        """
    )

    assert result.kind == "exact"
    assert result.global_member_writes == frozenset()
    assert result.possible_global_member_writes == frozenset()
    assert result.completion_outcomes == frozenset({"throw"})


def test_spreading_static_array_invokes_callee() -> None:
    result = analyze(
        """
        function apply(value){globalThis.atob=replacement;}
        apply(...[1]);
        """
    )

    assert result.kind == "exact"
    assert result.global_member_writes == frozenset({("globalThis", "atob")})
    assert result.possible_global_member_writes == frozenset()
    assert result.completion_outcomes == frozenset({"normal"})


def test_object_binding_destructure_from_null_throws_before_later_effect() -> None:
    result = analyze(
        "const {value}=null; globalThis.atob=replacement;",
    )

    assert result.kind == "exact"
    assert result.global_member_writes == frozenset()
    assert result.possible_global_member_writes == frozenset()
    assert result.completion_outcomes == frozenset({"throw"})


def test_object_binding_destructure_from_object_reaches_later_effect() -> None:
    result = analyze(
        "const {value}={value:1}; globalThis.atob=replacement;",
    )

    assert result.kind == "exact"
    assert result.global_member_writes == frozenset({("globalThis", "atob")})
    assert result.possible_global_member_writes == frozenset()
    assert result.completion_outcomes == frozenset({"normal"})


def test_destructuring_assignment_records_global_member_target() -> None:
    result = analyze(
        "({value:globalThis.atob}={value:replacement});",
    )

    assert result.kind == "exact"
    assert result.global_member_writes == frozenset({("globalThis", "atob")})
    assert result.possible_global_member_writes == frozenset()
    assert result.completion_outcomes == frozenset({"normal"})


def test_destructuring_assignment_to_local_binding_is_not_global() -> None:
    result = analyze(
        "let local;({value:local}={value:replacement});",
    )

    assert result.kind == "exact"
    assert result.global_member_writes == frozenset()
    assert result.possible_global_member_writes == frozenset()


def test_null_member_access_throws_before_later_effect() -> None:
    result = analyze(
        "null.value; globalThis.atob=replacement;",
    )

    assert result.kind == "exact"
    assert result.global_member_writes == frozenset()
    assert result.possible_global_member_writes == frozenset()
    assert result.completion_outcomes == frozenset({"throw"})


def test_optional_null_member_access_reaches_later_effect() -> None:
    result = analyze(
        "null?.value; globalThis.atob=replacement;",
    )

    assert result.kind == "exact"
    assert result.global_member_writes == frozenset({("globalThis", "atob")})
    assert result.possible_global_member_writes == frozenset()
    assert result.completion_outcomes == frozenset({"normal"})


@pytest.mark.parametrize("heritage", ["1", "undefined"])
def test_invalid_class_heritage_throws_before_static_elements(heritage: str) -> None:
    result = analyze(
        f"class C extends {heritage}{{static{{globalThis.atob=replacement;}}}}",
    )

    assert result.kind == "exact"
    assert result.global_member_writes == frozenset()
    assert result.possible_global_member_writes == frozenset()
    assert result.completion_outcomes == frozenset({"throw"})


def test_constructable_class_heritage_runs_static_elements() -> None:
    result = analyze(
        "class Base{} class C extends Base{static{globalThis.atob=replacement;}}",
    )

    assert result.kind == "exact"
    assert result.global_member_writes == frozenset({("globalThis", "atob")})
    assert result.possible_global_member_writes == frozenset()
    assert result.completion_outcomes == frozenset({"normal"})


def test_coercive_equality_uses_javascript_semantics() -> None:
    result = analyze(
        "if (0 == false) { globalThis.atob=replacement; }",
    )

    assert result.kind == "exact"
    assert result.global_member_writes == frozenset({("globalThis", "atob")})
    assert result.possible_global_member_writes == frozenset()


def test_strict_equality_does_not_coerce_boolean_to_number() -> None:
    result = analyze(
        "if (0 === false) { globalThis.atob=replacement; }",
    )

    assert result.kind == "exact"
    assert result.global_member_writes == frozenset()
    assert result.possible_global_member_writes == frozenset()


def test_object_assign_unknown_source_fails_closed() -> None:
    result = analyze(
        "Object.assign(globalThis, unknownSource);",
    )

    assert result.kind == "exact"
    assert result.global_member_writes == frozenset()
    assert result.possible_global_member_writes == frozenset()
    assert result.completion_outcomes == frozenset({"normal", "throw"})
    assert result.has_unknown_effects is True


def test_object_assign_known_source_records_exact_properties() -> None:
    result = analyze(
        "Object.assign(globalThis, {atob:replacement});",
    )

    assert result.kind == "exact"
    assert result.global_member_writes == frozenset({("globalThis", "atob")})
    assert result.possible_global_member_writes == frozenset()
    assert result.completion_outcomes == frozenset({"normal"})
    assert result.has_unknown_effects is False


def test_define_property_dynamic_name_fails_closed() -> None:
    result = analyze(
        "Object.defineProperty(globalThis, dynamicName, {value:replacement});",
    )

    assert result.kind == "exact"
    assert result.global_member_writes == frozenset()
    assert result.possible_global_member_writes == frozenset()
    assert result.completion_outcomes == frozenset({"normal", "throw"})
    assert result.has_unknown_effects is True


def test_define_property_static_name_records_exact_property() -> None:
    result = analyze(
        "Object.defineProperty(globalThis, 'atob', {value:replacement});",
    )

    assert result.kind == "exact"
    assert result.global_member_writes == frozenset({("globalThis", "atob")})
    assert result.possible_global_member_writes == frozenset()
    assert result.completion_outcomes == frozenset({"normal"})
    assert result.has_unknown_effects is False


def test_sloppy_plain_call_binds_this_to_global_object() -> None:
    result = analyze(
        "function apply(){this.atob=replacement;} apply();",
    )

    assert result.kind == "exact"
    assert result.global_member_writes == frozenset({("globalThis", "atob")})
    assert result.possible_global_member_writes == frozenset()
    assert result.completion_outcomes == frozenset({"normal"})


def test_strict_plain_call_binds_this_to_undefined() -> None:
    result = analyze(
        "function apply(){'use strict';this.atob=replacement;} apply();",
    )

    assert result.kind == "exact"
    assert result.global_member_writes == frozenset()
    assert result.possible_global_member_writes == frozenset()
    assert result.completion_outcomes == frozenset({"throw"})


@pytest.mark.parametrize(
    "source",
    [
        "(null?.value).nested; globalThis.atob=replacement;",
        "(null?.apply)(); globalThis.atob=replacement;",
    ],
)
def test_grouped_optional_chain_result_is_subject_to_followup_abruptness(source: str) -> None:
    result = analyze(source)

    assert result.kind == "exact"
    assert result.global_member_writes == frozenset()
    assert result.possible_global_member_writes == frozenset()
    assert result.completion_outcomes == frozenset({"throw"})


def test_ungrouped_optional_chain_short_circuits_whole_call() -> None:
    result = analyze(
        "null?.apply(); globalThis.atob=replacement;",
    )

    assert result.kind == "exact"
    assert result.global_member_writes == frozenset({("globalThis", "atob")})
    assert result.possible_global_member_writes == frozenset()
    assert result.completion_outcomes == frozenset({"normal"})


def test_typeof_lexical_tdz_throws_before_later_effect() -> None:
    result = analyze(
        "typeof value; globalThis.atob=replacement; let value;",
    )

    assert result.kind == "exact"
    assert result.global_member_writes == frozenset()
    assert result.possible_global_member_writes == frozenset()
    assert result.completion_outcomes == frozenset({"throw"})


@pytest.mark.parametrize("mutation", ["value++", "value+=1"])
def test_const_update_and_compound_assignment_throw_before_later_effect(
    mutation: str,
) -> None:
    result = analyze(
        f"const value=0;{mutation};globalThis.atob=replacement;",
    )

    assert result.kind == "exact"
    assert result.global_member_writes == frozenset()
    assert result.possible_global_member_writes == frozenset()
    assert result.completion_outcomes == frozenset({"throw"})


def test_bigint_switch_case_does_not_equal_number_discriminant() -> None:
    result = analyze(
        "switch(1){case 1n:globalThis.atob=replacement;}",
    )

    assert result.kind == "exact"
    assert result.global_member_writes == frozenset()
    assert result.possible_global_member_writes == frozenset()
    assert result.completion_outcomes == frozenset({"normal"})


def test_bigint_switch_case_matches_bigint_discriminant() -> None:
    result = analyze(
        "switch(1n){case 1n:globalThis.atob=replacement;}",
    )

    assert result.kind == "exact"
    assert result.global_member_writes == frozenset({("globalThis", "atob")})
    assert result.possible_global_member_writes == frozenset()


def test_duplicate_switch_default_is_invalid_script() -> None:
    result = analyze(
        "switch(1){default:;default:;}",
    )

    assert result.kind == "invalid"
    assert result.global_member_writes == frozenset()
    assert result.possible_global_member_writes == frozenset()
    assert result.completion_outcomes == frozenset({"throw"})


def test_deep_static_helper_chain_fails_closed_without_python_recursion_escape() -> None:
    depth = 200
    source = "".join(
        [
            *[f"function f{index}(){{f{index + 1}();}}" for index in range(depth - 1)],
            f"function f{depth - 1}(){{globalThis.atob=replacement;}}",
            "f0();",
        ]
    )

    result = analyze(
        source,
        source_limit=len(source),
        node_limit=20_000,
    )

    assert result.kind == "limit_exhausted"
    assert result.global_member_writes == frozenset()
    assert result.possible_global_member_writes == frozenset()
    assert result.completion_outcomes == frozenset({"normal", "throw"})
    assert result.has_unknown_effects is True


@pytest.mark.parametrize("iterable", ["null", "undefined"])
def test_for_in_nullish_value_has_zero_iterations(iterable: str) -> None:
    result = analyze(
        f"for(const value in {iterable}){{globalThis.atob=replacement;}}",
    )

    assert result.kind == "exact"
    assert result.global_member_writes == frozenset()
    assert result.possible_global_member_writes == frozenset()
    assert result.completion_outcomes == frozenset({"normal"})


def test_for_in_known_object_property_executes_body() -> None:
    result = analyze(
        "for(const value in {key:1}){globalThis.atob=replacement;}",
    )

    assert result.kind == "exact"
    assert result.global_member_writes == frozenset({("globalThis", "atob")})
    assert result.possible_global_member_writes == frozenset()


def test_unknown_switch_with_default_only_has_definite_effect() -> None:
    result = analyze(
        "switch(globalThis.flag){default:globalThis.atob=replacement;}",
    )

    assert result.kind == "exact"
    assert result.global_member_writes == frozenset({("globalThis", "atob")})
    assert result.possible_global_member_writes == frozenset()


def test_unknown_switch_same_effect_in_every_path_is_definite() -> None:
    result = analyze(
        """
        switch(globalThis.flag){
          case 1:globalThis.atob=replacement;break;
          default:globalThis.atob=replacement;
        }
        """
    )

    assert result.kind == "exact"
    assert result.global_member_writes == frozenset({("globalThis", "atob")})
    assert result.possible_global_member_writes == frozenset()


def test_abrupt_first_switch_test_skips_later_tests_and_body() -> None:
    result = analyze(
        """
        switch(globalThis.flag){
          case (()=>{throw 0;})():break;
          case (globalThis.atob=replacement,1):break;
        }
        globalThis.btoa=replacement;
        """
    )

    assert result.kind == "exact"
    assert result.global_member_writes == frozenset()
    assert result.possible_global_member_writes == frozenset()
    assert result.completion_outcomes == frozenset({"throw"})


@pytest.mark.parametrize(
    "source",
    [
        "const {host}={host:globalThis};host.atob=replacement;",
        "const [host]=[globalThis];host.atob=replacement;",
        ("function apply({host}){host.atob=replacement;}apply({host:globalThis});"),
        "for(const host of [globalThis]){host.atob=replacement;}",
    ],
)
def test_destructuring_and_iteration_preserve_static_alias_values(source: str) -> None:
    result = analyze(source)

    assert result.kind == "exact"
    assert result.global_member_writes == frozenset({("globalThis", "atob")})
    assert result.possible_global_member_writes == frozenset()
    assert result.completion_outcomes == frozenset({"normal"})


@pytest.mark.parametrize(
    "source",
    [
        "while(false){function invalid(){break;}}",
        "while(false){function invalid(){continue;}}",
        "label:{continue label;}",
        "const invalid=()=>super.value;",
        "class Invalid{constructor(){}constructor(){}}",
        "class Invalid{#value;#value;}",
        "function invalid(){'use strict';let eval;}",
        "function invalid(eval){'use strict';}",
        "function invalid(value,value){'use strict';}",
        "function invalid(value,value=1){}",
        "function invalid(host){let host;}",
    ],
)
def test_recursive_script_early_error_boundaries(source: str) -> None:
    result = analyze(source)

    assert result.kind == "invalid"
    assert result.names == frozenset()
    assert result.global_member_writes == frozenset()
    assert result.completion_outcomes == frozenset({"throw"})


@pytest.mark.parametrize(
    "source",
    [
        "function valid(value,value){}",
        "class Valid{constructor(){}}",
        "class Base{method(){return super.value;}}",
    ],
)
def test_matched_script_early_error_controls(source: str) -> None:
    result = analyze(source)

    assert result.kind == "exact"


@pytest.mark.parametrize(
    "loop",
    [
        "for(let host={};false;){}",
        "for(let host of [{}]){}",
        "switch(1){case 1:let host={};break;}",
    ],
)
def test_loop_and_switch_lexical_bindings_do_not_overwrite_outer_alias(loop: str) -> None:
    result = analyze(
        f"let host=globalThis;{loop}host.atob=replacement;",
    )

    assert result.kind == "exact"
    assert result.global_member_writes == frozenset({("globalThis", "atob")})
    assert result.possible_global_member_writes == frozenset()


def test_switch_case_lexical_tdz_applies_across_all_cases() -> None:
    result = analyze(
        """
        switch(1){
          case 1:globalThis.atob;break;
          case 2:let globalThis;
        }
        window.atob=replacement;
        """
    )

    assert result.kind == "exact"
    assert result.global_member_writes == frozenset()
    assert result.possible_global_member_writes == frozenset()
    assert result.completion_outcomes == frozenset({"throw"})


def test_sloppy_delete_lexical_binding_does_not_mutate_alias() -> None:
    result = analyze(
        "let host=globalThis;delete host;host.atob=replacement;",
    )

    assert result.kind == "exact"
    assert result.global_member_writes == frozenset({("globalThis", "atob")})
    assert result.possible_global_member_writes == frozenset()


def test_regexp_literal_is_statically_truthy() -> None:
    result = analyze(
        "if(/value/){globalThis.atob=replacement;}",
    )

    assert result.kind == "exact"
    assert result.global_member_writes == frozenset({("globalThis", "atob")})
    assert result.possible_global_member_writes == frozenset()


def test_var_redeclaration_without_initializer_preserves_alias() -> None:
    result = analyze(
        "var host=globalThis;var host;host.atob=replacement;",
    )

    assert result.kind == "exact"
    assert result.global_member_writes == frozenset({("globalThis", "atob")})
    assert result.possible_global_member_writes == frozenset()


def test_parameter_var_redeclaration_without_initializer_preserves_argument() -> None:
    result = analyze(
        """
        function apply(host){var host;host.atob=replacement;}
        apply(globalThis);
        """
    )

    assert result.kind == "exact"
    assert result.global_member_writes == frozenset({("globalThis", "atob")})
    assert result.possible_global_member_writes == frozenset()


def test_var_initializer_still_replaces_existing_alias() -> None:
    result = analyze(
        "var host=globalThis;var host={};host.atob=replacement;",
    )

    assert result.kind == "exact"
    assert result.global_member_writes == frozenset()
    assert result.possible_global_member_writes == frozenset()


def test_for_with_omitted_test_and_break_reaches_later_effect() -> None:
    result = analyze(
        "for (;;) { break; } globalThis.atob=replacement;",
    )

    assert result.kind == "exact"
    assert result.global_member_writes == frozenset({("globalThis", "atob")})
    assert result.possible_global_member_writes == frozenset()
    assert result.completion_outcomes == frozenset({"normal"})


def test_for_with_omitted_test_and_no_break_does_not_complete() -> None:
    result = analyze(
        "for (;;) {} globalThis.atob=replacement;",
    )

    assert result.kind == "exact"
    assert result.global_member_writes == frozenset()
    assert result.possible_global_member_writes == frozenset()
    assert result.completion_outcomes == frozenset()


def test_statically_bounded_for_loop_evaluates_later_iterations() -> None:
    result = analyze(
        """
        for (let index=0; index<2; index++) {
          if (index===1) { globalThis.atob=replacement; }
        }
        """
    )

    assert result.kind == "exact"
    assert result.global_member_writes == frozenset({("globalThis", "atob")})
    assert result.possible_global_member_writes == frozenset()
    assert result.completion_outcomes == frozenset({"normal"})


def test_single_iteration_for_loop_skips_second_iteration_only_effect() -> None:
    result = analyze(
        """
        for (let index=0; index<1; index++) {
          if (index===1) { globalThis.atob=replacement; }
        }
        """
    )

    assert result.kind == "exact"
    assert result.global_member_writes == frozenset()
    assert result.possible_global_member_writes == frozenset()
    assert result.completion_outcomes == frozenset({"normal"})


@pytest.mark.parametrize(
    "source",
    [
        "let host=globalThis;host||={};host.atob=replacement;",
        "let host=null;host||=globalThis;host.atob=replacement;",
        "let host=globalThis;host??={};host.atob=replacement;",
        "let host=null;host??=globalThis;host.atob=replacement;",
    ],
)
def test_logical_assignment_preserves_or_installs_global_alias(source: str) -> None:
    result = analyze(source)

    assert result.kind == "exact"
    assert result.global_member_writes == frozenset({("globalThis", "atob")})
    assert result.possible_global_member_writes == frozenset()
    assert result.completion_outcomes == frozenset({"normal"})


def test_taken_and_assignment_replaces_global_alias() -> None:
    result = analyze(
        "let host=globalThis;host&&={};host.atob=replacement;",
    )

    assert result.kind == "exact"
    assert result.global_member_writes == frozenset()
    assert result.possible_global_member_writes == frozenset()
    assert result.completion_outcomes == frozenset({"normal"})


def test_skipped_and_assignment_retains_null_and_member_access_throws() -> None:
    result = analyze(
        "let host=null;host&&=globalThis;host.atob=replacement;",
    )

    assert result.kind == "exact"
    assert result.global_member_writes == frozenset()
    assert result.possible_global_member_writes == frozenset()
    assert result.completion_outcomes == frozenset({"throw"})


def test_object_spread_ignores_nullish_source() -> None:
    result = analyze(
        "const object={...null};globalThis.atob=replacement;",
    )

    assert result.kind == "exact"
    assert result.global_member_writes == frozenset({("globalThis", "atob")})
    assert result.possible_global_member_writes == frozenset()
    assert result.completion_outcomes == frozenset({"normal"})


def test_array_spread_null_throws_before_later_effect() -> None:
    result = analyze(
        "const array=[...null];globalThis.atob=replacement;",
    )

    assert result.kind == "exact"
    assert result.global_member_writes == frozenset()
    assert result.possible_global_member_writes == frozenset()
    assert result.completion_outcomes == frozenset({"throw"})


def test_async_pre_await_effect_and_following_caller_effect_are_definite() -> None:
    result = analyze(
        """
        async function run(){
          globalThis.atob=replacement;
          await 0;
        }
        run();
        globalThis.btoa=replacement;
        """
    )

    assert result.kind == "exact"
    assert result.global_member_writes == frozenset(
        {
            ("globalThis", "atob"),
            ("globalThis", "btoa"),
        }
    )
    assert result.possible_global_member_writes == frozenset()
    assert result.completion_outcomes == frozenset({"normal"})
    assert result.has_unknown_effects is False


def test_async_post_await_effect_is_possible_while_caller_continues() -> None:
    result = analyze(
        """
        async function run(){
          await 0;
          globalThis.atob=replacement;
        }
        run();
        globalThis.btoa=replacement;
        """
    )

    assert result.kind == "exact"
    assert result.global_member_writes == frozenset({("globalThis", "btoa")})
    assert result.possible_global_member_writes == frozenset({("globalThis", "atob")})
    assert result.completion_outcomes == frozenset({"normal"})
    assert result.has_unknown_effects is False


@pytest.mark.parametrize(
    ("depth", "kind", "writes"),
    [
        (64, "exact", frozenset({("globalThis", "atob")})),
        (65, "limit_exhausted", frozenset()),
    ],
)
def test_static_helper_call_depth_has_exact_n_and_n_plus_one_boundary(
    depth: int,
    kind: str,
    writes: frozenset[tuple[str, str]],
) -> None:
    source = "".join(
        [
            *[f"function f{index}(){{f{index + 1}();}}" for index in range(depth - 1)],
            f"function f{depth - 1}(){{globalThis.atob=replacement;}}",
            "f0();",
        ]
    )

    result = analyze(
        source,
        source_limit=len(source),
        node_limit=20_000,
    )

    assert result.kind == kind
    assert result.global_member_writes == writes
    assert result.possible_global_member_writes == frozenset()
    assert result.completion_outcomes == (
        frozenset({"normal"}) if kind == "exact" else frozenset({"normal", "throw"})
    )
    assert result.has_unknown_effects is (kind != "exact")


def test_member_method_call_uses_receiver_instead_of_sloppy_global_this() -> None:
    result = analyze(
        """
        const object={apply(){this.atob=replacement;}};
        object.apply();
        """
    )

    assert result.kind == "exact"
    assert result.global_member_writes == frozenset()
    assert result.possible_global_member_writes == frozenset()
    assert result.completion_outcomes == frozenset({"normal"})


def test_extracted_sloppy_method_uses_global_this_on_plain_call() -> None:
    result = analyze(
        """
        const object={apply(){this.atob=replacement;}};
        const apply=object.apply;
        apply();
        """
    )

    assert result.kind == "exact"
    assert result.global_member_writes == frozenset({("globalThis", "atob")})
    assert result.possible_global_member_writes == frozenset()
    assert result.completion_outcomes == frozenset({"normal"})


def test_class_name_is_available_to_static_initialization() -> None:
    result = analyze(
        """
        class Current {
          static value=Current;
          static { globalThis.atob=replacement; }
        }
        """
    )

    assert result.kind == "exact"
    assert result.global_member_writes == frozenset({("globalThis", "atob")})
    assert result.possible_global_member_writes == frozenset()
    assert result.completion_outcomes == frozenset({"normal"})


def test_class_name_remains_tdz_during_computed_key_evaluation() -> None:
    result = analyze(
        "class Current{[Current](){}} globalThis.atob=replacement;",
    )

    assert result.kind == "exact"
    assert result.global_member_writes == frozenset()
    assert result.possible_global_member_writes == frozenset()
    assert result.completion_outcomes == frozenset({"throw"})


def test_private_getter_and_setter_pair_is_valid() -> None:
    result = analyze(
        "class Valid{get #value(){return 1}set #value(next){}}",
    )

    assert result.kind == "exact"
    assert result.completion_outcomes == frozenset({"normal"})


def test_statically_bounded_do_while_evaluates_later_iterations() -> None:
    result = analyze(
        """
        let index=0;
        do {
          index++;
          if (index===2) { globalThis.atob=replacement; }
        } while (index<2);
        globalThis.btoa=replacement;
        """
    )

    assert result.kind == "exact"
    assert result.global_member_writes == frozenset(
        {
            ("globalThis", "atob"),
            ("globalThis", "btoa"),
        }
    )
    assert result.possible_global_member_writes == frozenset()
    assert result.completion_outcomes == frozenset({"normal"})


@pytest.mark.parametrize(
    "source",
    [
        "'use strict';eval=1;",
        "'use strict';arguments++;",
        "'use strict';(function eval(){});",
        "'use strict';try{}catch(eval){}",
        "class eval{}",
        "function invalid(){'use strict';try{}catch(arguments){}}",
        "const invalid=()=>new.target;",
    ],
)
def test_additional_recursive_early_error_boundaries(source: str) -> None:
    result = analyze(source)

    assert result.kind == "invalid"
    assert result.global_member_writes == frozenset()
    assert result.completion_outcomes == frozenset({"throw"})


def test_new_target_inside_ordinary_function_is_valid() -> None:
    result = analyze(
        "function valid(){return new.target;}",
    )

    assert result.kind == "exact"
    assert result.completion_outcomes == frozenset({"normal"})


def test_dynamic_computed_global_member_write_fails_closed() -> None:
    result = analyze(
        "globalThis[dynamicName]=replacement;",
    )

    assert result.kind == "exact"
    assert result.global_member_writes == frozenset()
    assert result.possible_global_member_writes == frozenset()
    assert result.completion_outcomes == frozenset({"normal", "throw"})
    assert result.has_unknown_effects is True


def test_computed_object_assign_source_fails_closed() -> None:
    result = analyze(
        "Object.assign(globalThis,{[dynamicName]:replacement});",
    )

    assert result.kind == "exact"
    assert result.global_member_writes == frozenset()
    assert result.possible_global_member_writes == frozenset()
    assert result.completion_outcomes == frozenset({"normal", "throw"})
    assert result.has_unknown_effects is True


def test_object_setter_assignment_executes_setter_body() -> None:
    result = analyze(
        """
        const object={
          set value(next){globalThis.atob=next;}
        };
        object.value=replacement;
        """
    )

    assert result.kind == "exact"
    assert result.global_member_writes == frozenset({("globalThis", "atob")})
    assert result.possible_global_member_writes == frozenset()
    assert result.completion_outcomes == frozenset({"normal"})


def test_tagged_member_call_uses_object_receiver() -> None:
    result = analyze(
        """
        const object={tag(){this.atob=replacement;}};
        object.tag`value`;
        """
    )

    assert result.kind == "exact"
    assert result.global_member_writes == frozenset()
    assert result.possible_global_member_writes == frozenset()
    assert result.completion_outcomes == frozenset({"normal"})


def test_extracted_tag_uses_sloppy_global_this() -> None:
    result = analyze(
        """
        const object={tag(){this.atob=replacement;}};
        const tag=object.tag;
        tag`value`;
        """
    )

    assert result.kind == "exact"
    assert result.global_member_writes == frozenset({("globalThis", "atob")})
    assert result.possible_global_member_writes == frozenset()
    assert result.completion_outcomes == frozenset({"normal"})


def test_define_property_invalid_descriptor_throws_without_mutation() -> None:
    result = analyze(
        "Object.defineProperty(globalThis,'atob',null);",
    )

    assert result.kind == "exact"
    assert result.global_member_writes == frozenset()
    assert result.possible_global_member_writes == frozenset()
    assert result.completion_outcomes == frozenset({"throw"})
    assert result.has_unknown_effects is False


def test_object_assign_null_target_throws_without_source_effect() -> None:
    result = analyze(
        "Object.assign(null,{atob:replacement});",
    )

    assert result.kind == "exact"
    assert result.global_member_writes == frozenset()
    assert result.possible_global_member_writes == frozenset()
    assert result.completion_outcomes == frozenset({"throw"})
    assert result.has_unknown_effects is False


def test_sloppy_delete_lexical_binding_returns_false_for_branch_selection() -> None:
    result = analyze(
        """
        let host=globalThis;
        if(delete host){host={};}
        host.atob=replacement;
        """
    )

    assert result.kind == "exact"
    assert result.global_member_writes == frozenset({("globalThis", "atob")})
    assert result.possible_global_member_writes == frozenset()
    assert result.completion_outcomes == frozenset({"normal"})


def test_sloppy_delete_unresolvable_identifier_returns_true_control() -> None:
    result = analyze(
        "if(delete absent){globalThis.atob=replacement;}",
    )

    assert result.kind == "exact"
    assert result.global_member_writes == frozenset({("globalThis", "atob")})
    assert result.possible_global_member_writes == frozenset()
    assert result.completion_outcomes == frozenset({"normal"})


def test_delete_non_reference_still_evaluates_its_operand_effect() -> None:
    result = analyze(
        "delete(globalThis.atob=replacement);",
    )

    assert result.kind == "exact"
    assert result.global_member_writes == frozenset({("globalThis", "atob")})
    assert result.possible_global_member_writes == frozenset()
    assert result.completion_outcomes == frozenset({"normal"})


def test_tagged_template_passes_static_substitution_values_to_tag() -> None:
    result = analyze(
        """
        function tag(parts,host){host.atob=replacement;}
        tag`${globalThis}`;
        """
    )

    assert result.kind == "exact"
    assert result.global_member_writes == frozenset({("globalThis", "atob")})
    assert result.possible_global_member_writes == frozenset()
    assert result.completion_outcomes == frozenset({"normal"})


def test_tagged_template_non_global_substitution_is_matched_control() -> None:
    result = analyze(
        """
        function tag(parts,host){host.atob=replacement;}
        tag`${{}}`;
        """
    )

    assert result.kind == "exact"
    assert result.global_member_writes == frozenset()
    assert result.possible_global_member_writes == frozenset()
    assert result.completion_outcomes == frozenset({"normal"})


def test_incomplete_computed_object_for_of_fails_closed_as_possible_iterable() -> None:
    result = analyze(
        """
        const key=globalThis.iteratorKey;
        const iterable={[key]:replacement};
        for(const value of iterable){globalThis.atob=replacement;}
        """
    )

    assert result.kind == "exact"
    assert result.global_member_writes == frozenset()
    assert result.possible_global_member_writes == frozenset({("globalThis", "atob")})
    assert result.completion_outcomes == frozenset({"normal", "throw"})
    assert result.has_unknown_effects is True


def test_complete_plain_object_for_of_is_definitely_non_iterable_control() -> None:
    result = analyze(
        """
        for(const value of {item:replacement}){globalThis.atob=replacement;}
        """
    )

    assert result.kind == "exact"
    assert result.global_member_writes == frozenset()
    assert result.possible_global_member_writes == frozenset()
    assert result.completion_outcomes == frozenset({"throw"})
    assert result.has_unknown_effects is False


def test_dynamic_local_getter_lookup_records_possible_accessor_effect() -> None:
    result = analyze(
        """
        const key=globalThis.key;
        const object={get value(){globalThis.atob=replacement;}};
        object[key];
        """
    )

    assert result.kind == "exact"
    assert result.global_member_writes == frozenset()
    assert result.possible_global_member_writes == frozenset({("globalThis", "atob")})
    assert result.completion_outcomes == frozenset({"normal", "throw"})
    assert result.has_unknown_effects is True


def test_dynamic_local_setter_lookup_records_possible_accessor_effect() -> None:
    result = analyze(
        """
        const key=globalThis.key;
        const object={set value(host){host.atob=replacement;}};
        object[key]=globalThis;
        """
    )

    assert result.kind == "exact"
    assert result.global_member_writes == frozenset()
    assert result.possible_global_member_writes == frozenset({("globalThis", "atob")})
    assert result.completion_outcomes == frozenset({"normal", "throw"})
    assert result.has_unknown_effects is True


def test_object_assign_passes_getter_result_to_target_setter() -> None:
    result = analyze(
        """
        const source={get value(){return globalThis;}};
        const target={set value(host){host.atob=replacement;}};
        Object.assign(target,source);
        """
    )

    assert result.kind == "exact"
    assert result.global_member_writes == frozenset({("globalThis", "atob")})
    assert result.possible_global_member_writes == frozenset()
    assert result.completion_outcomes == frozenset({"normal"})


@pytest.mark.parametrize(
    "call",
    [
        "Object.defineProperty(null,'value',{value:1})",
        "Object.defineProperty(1,'value',{value:1})",
        "Object.defineProperties(undefined,{value:{value:1}})",
        "Reflect.set(null,'value',1)",
        "Reflect.set('text','value',1)",
    ],
)
def test_object_mutation_builtins_reject_invalid_targets_before_later_effect(
    call: str,
) -> None:
    result = analyze(
        f"{call};globalThis.atob=replacement;",
    )

    assert result.kind == "exact"
    assert result.global_member_writes == frozenset()
    assert result.possible_global_member_writes == frozenset()
    assert result.completion_outcomes == frozenset({"throw"})
    assert result.has_unknown_effects is False


def test_reflect_set_executes_known_local_target_setter() -> None:
    result = analyze(
        """
        const target={set value(host){host.atob=replacement;}};
        Reflect.set(target,'value',globalThis);
        """
    )

    assert result.kind == "exact"
    assert result.global_member_writes == frozenset({("globalThis", "atob")})
    assert result.possible_global_member_writes == frozenset()
    assert result.completion_outcomes == frozenset({"normal"})


def test_object_assign_ignores_nullish_sources() -> None:
    result = analyze(
        """
        Object.assign(globalThis,null,undefined,{atob:replacement});
        """
    )

    assert result.kind == "exact"
    assert result.global_member_writes == frozenset({("globalThis", "atob")})
    assert result.possible_global_member_writes == frozenset()
    assert result.completion_outcomes == frozenset({"normal"})
    assert result.has_unknown_effects is False


@pytest.mark.parametrize(
    "descriptor",
    [
        "{get:1}",
        "{set:null}",
        "{get(){},value:replacement}",
    ],
)
def test_define_property_rejects_invalid_static_descriptor_without_host_write(
    descriptor: str,
) -> None:
    result = analyze(
        f"Object.defineProperty(globalThis,'atob',{descriptor});",
    )

    assert result.kind == "exact"
    assert result.global_member_writes == frozenset()
    assert result.possible_global_member_writes == frozenset()
    assert result.completion_outcomes == frozenset({"throw"})
    assert result.has_unknown_effects is False


def test_define_properties_rejects_invalid_nested_descriptor_without_host_write() -> None:
    result = analyze(
        "Object.defineProperties(globalThis,{atob:{get:1}});",
    )

    assert result.kind == "exact"
    assert result.global_member_writes == frozenset()
    assert result.possible_global_member_writes == frozenset()
    assert result.completion_outcomes == frozenset({"throw"})
    assert result.has_unknown_effects is False


def test_define_property_executes_descriptor_getter_before_host_write() -> None:
    result = analyze(
        """
        const descriptor={
          get get(){globalThis.btoa=replacement;return undefined;}
        };
        Object.defineProperty(globalThis,'atob',descriptor);
        """
    )

    assert result.kind == "exact"
    assert result.global_member_writes == frozenset(
        {
            ("globalThis", "atob"),
            ("globalThis", "btoa"),
        }
    )
    assert result.possible_global_member_writes == frozenset()
    assert result.completion_outcomes == frozenset({"normal"})
    assert result.has_unknown_effects is False


def test_object_assign_mixed_getter_keeps_setter_write_possible_and_throw() -> None:
    result = analyze(
        """
        const source={
          get value(){
            if(globalThis.flag){throw 0;}
            return globalThis;
          }
        };
        const target={set value(host){host.atob=replacement;}};
        Object.assign(target,source);
        """
    )

    assert result.kind == "exact"
    assert result.global_member_writes == frozenset()
    assert result.possible_global_member_writes == frozenset({("globalThis", "atob")})
    assert result.completion_outcomes == frozenset({"normal", "throw"})
    assert result.has_unknown_effects is False


def test_object_assign_preserves_mixed_target_setter_completion() -> None:
    result = analyze(
        """
        const source={value:globalThis};
        const target={
          set value(host){
            if(globalThis.flag){throw 0;}
            host.atob=replacement;
          }
        };
        Object.assign(target,source);
        """
    )

    assert result.kind == "exact"
    assert result.global_member_writes == frozenset()
    assert result.possible_global_member_writes == frozenset({("globalThis", "atob")})
    assert result.completion_outcomes == frozenset({"normal", "throw"})
    assert result.has_unknown_effects is False


@pytest.mark.parametrize(
    ("source", "expected_writes", "expected_outcomes"),
    [
        (
            "throw new Error();window.atob=replacement;",
            frozenset(),
            frozenset({"throw"}),
        ),
        (
            "window.atob=replacement;throw new Error();",
            frozenset({("window", "atob")}),
            frozenset({"throw"}),
        ),
        (
            "try{throw new Error();}catch(error){window.atob=replacement;}",
            frozenset({("window", "atob")}),
            frozenset({"normal"}),
        ),
        (
            "throw Error('message');",
            frozenset(),
            frozenset({"throw"}),
        ),
    ],
)
def test_unbound_error_constructor_remains_fail_closed_for_outer_eval_state(
    source: str,
    expected_writes: frozenset[tuple[str, str]],
    expected_outcomes: frozenset[str],
) -> None:
    result = analyze(source)

    assert result.kind == "exact"
    assert result.global_member_writes == expected_writes
    assert result.possible_global_member_writes == frozenset()
    assert result.completion_outcomes == expected_outcomes
    assert result.has_unknown_effects is True


def test_shadowed_error_constructor_remains_unknown() -> None:
    result = analyze(
        """
        const Error=unknownConstructor;
        try{throw new Error();}catch(error){}
        """
    )

    assert result.kind == "exact"
    assert result.global_member_writes == frozenset()
    assert result.completion_outcomes == frozenset({"normal"})
    assert result.has_unknown_effects is True


def test_external_optional_property_read_remains_fail_closed() -> None:
    result = analyze(
        "const value=globalThis.config?.name ?? '/safe';",
    )

    assert result.kind == "exact"
    assert result.global_member_writes == frozenset()
    assert result.possible_global_member_writes == frozenset()
    assert result.completion_outcomes == frozenset({"normal", "throw"})
    assert result.has_unknown_effects is True


def test_plain_local_optional_property_read_is_exact_control() -> None:
    result = analyze(
        "const config={name:'value'};const value=config?.name ?? '/safe';",
    )

    assert result.kind == "exact"
    assert result.global_member_writes == frozenset()
    assert result.possible_global_member_writes == frozenset()
    assert result.completion_outcomes == frozenset({"normal"})
    assert result.has_unknown_effects is False


def test_known_optional_getter_effect_is_executed() -> None:
    result = analyze(
        """
        const config={get name(){globalThis.atob=replacement;}};
        config?.name;
        """
    )

    assert result.kind == "exact"
    assert result.global_member_writes == frozenset({("globalThis", "atob")})
    assert result.possible_global_member_writes == frozenset()
    assert result.completion_outcomes == frozenset({"normal"})
    assert result.has_unknown_effects is False


def test_nullish_optional_computed_property_skips_key_effect() -> None:
    result = analyze(
        "null?.[globalThis.atob=replacement];",
    )

    assert result.kind == "exact"
    assert result.global_member_writes == frozenset()
    assert result.possible_global_member_writes == frozenset()
    assert result.completion_outcomes == frozenset({"normal"})
    assert result.has_unknown_effects is False


@pytest.mark.parametrize(
    ("prefix", "expected_bare", "expected_global"),
    [
        (
            "Error=unknownConstructor;",
            frozenset({"Error"}),
            frozenset(),
        ),
        (
            "globalThis.Error=unknownConstructor;",
            frozenset(),
            frozenset({("globalThis", "Error")}),
        ),
        (
            ("Object.defineProperty(globalThis,'Error',{value:unknownConstructor});"),
            frozenset(),
            frozenset({("globalThis", "Error")}),
        ),
    ],
)
def test_error_intrinsic_replacement_keeps_later_construction_unknown(
    prefix: str,
    expected_bare: frozenset[str],
    expected_global: frozenset[tuple[str, str]],
) -> None:
    result = analyze(
        f"{prefix}try{{throw new Error();}}catch(error){{}}",
    )

    assert result.kind == "exact"
    assert result.bare_writes == expected_bare
    assert result.global_member_writes == expected_global
    assert result.completion_outcomes == frozenset({"normal"})
    assert result.has_unknown_effects is True


def test_error_object_message_coercion_remains_fail_closed() -> None:
    result = analyze(
        """
        try{
          throw Error({
            toString(){
              globalThis.atob=replacement;
              return 'message';
            }
          });
        }catch(error){}
        """
    )

    assert result.kind == "exact"
    assert result.global_member_writes == frozenset()
    assert result.possible_global_member_writes == frozenset()
    assert result.completion_outcomes == frozenset({"normal"})
    assert result.has_unknown_effects is True


def test_error_options_object_remains_fail_closed() -> None:
    result = analyze(
        """
        try{
          throw new Error('message',{
            get cause(){
              globalThis.atob=replacement;
              return null;
            }
          });
        }catch(error){}
        """
    )

    assert result.kind == "exact"
    assert result.global_member_writes == frozenset()
    assert result.possible_global_member_writes == frozenset()
    assert result.completion_outcomes == frozenset({"normal"})
    assert result.has_unknown_effects is True


@pytest.mark.parametrize(
    "expression",
    [
        "new Error()",
        "new Error(undefined)",
        "new Error(null)",
        "new Error(true)",
        "new Error(1)",
        "new Error(1n)",
        "new Error('message')",
        "Error('message')",
    ],
)
def test_unbound_error_with_zero_or_one_primitive_argument_remains_fail_closed(
    expression: str,
) -> None:
    result = analyze(
        f"{expression};",
    )

    assert result.kind == "exact"
    assert result.global_member_writes == frozenset()
    assert result.possible_global_member_writes == frozenset()
    assert result.completion_outcomes == frozenset({"normal", "throw"})
    assert result.has_unknown_effects is True


@pytest.mark.parametrize(
    "with_object",
    [
        "{Error:unknownConstructor}",
        "{}",
    ],
)
def test_error_construction_inside_with_scope_remains_fail_closed(
    with_object: str,
) -> None:
    result = analyze(
        f"with({with_object}){{try{{throw new Error();}}catch(error){{}}}}",
    )

    assert result.kind == "exact"
    assert result.global_member_writes == frozenset()
    assert result.possible_global_member_writes == frozenset()
    assert result.completion_outcomes == frozenset({"normal"})
    assert result.has_unknown_effects is True
