"""WP-Z Z-3: module-level source values reach external entry points the module body never runs.

A function the file declares for external use -- an ES or CommonJS export, a method or function
property of an exported class or object, a function stored on a browser global host, a top-level
function declaration of a classic script -- that the module body neither calls nor registers runs
only when external code invokes it, after the module body has completed. Its entry analysis now
starts from the module-level values the completed body left: a `const` binding is immutable after
its initializer (confirmed when straight-line); any other binding may be rewritten later
(probable, with the `module_state_unchanged_until_call` assumption). Closures that only live in
local bindings, callbacks handed to other code and returned functions keep the previous rule (no
flow from enclosing state; pinned by the existing false-positive regressions). Proven negatives
stay negative. The cross-module facts follow the same rule for relatively imported bindings.
"""

from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Any

import pytest

import bundleInspector.cli as cli
from bundleInspector.config import Config
from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.rules.base import AnalysisContext, RuleResult
from bundleInspector.rules.detectors import taint as taint_module
from bundleInspector.rules.detectors.taint import MODULE_FACTS_METADATA_KEY, TaintFlowDetector

_ASSUMPTION = "module_state_unchanged_until_call"


def _analyze(source: str, name: str = "wpz.js") -> tuple[list[RuleResult], AnalysisContext]:
    parsed = parse_js(source)
    assert parsed.success and parsed.ast is not None, parsed.errors
    ir = build_ir(parsed.ast, name, f"{name}-hash")
    context = AnalysisContext(file_url=name, file_hash=f"{name}-hash", source_content=source)
    return list(TaintFlowDetector().match(ir, context)), context


def _flows(source: str) -> list[RuleResult]:
    return _analyze(source)[0]


def _summary(flow: RuleResult) -> tuple[Any, ...]:
    metadata = flow.metadata
    return (
        metadata["source_line"],
        flow.line,
        metadata["source_kind"],
        metadata["sink"],
        metadata["evidence"],
        metadata.get("provenance_assumptions"),
    )


def _taint_events(context: AnalysisContext) -> list[dict[str, Any]]:
    return [
        event
        for event in context.metadata.get("analysis_incomplete", [])
        if isinstance(event, dict) and event.get("component") == "taint_detector"
    ]


# ------------------------------------------------------------------------- const: confirmed


@pytest.mark.parametrize(
    "source",
    [
        "const s = location.hash;\nexport function render() { el.innerHTML = s; }\n",
        "const s = location.hash;\nfunction render() { el.innerHTML = s; }\n",
        "const s = location.hash;\nexport default function () { el.innerHTML = s; }\n",
        "const s = location.hash;\nexport const render = () => { el.innerHTML = s; };\n",
        "const s = location.hash;\nexport class View { render() { this.el.innerHTML = s; } }\n",
        "const s = location.hash;\nexport default { methods: { render() { el.innerHTML = s; } } };\n",
        "const s = location.hash;\nconst render = () => { el.innerHTML = s; };\nexport { render };\n",
        "const s = location.hash;\nfunction render() { el.innerHTML = s; }\nexport { render as show };\n",
        "const s = location.hash;\nfunction render() { el.innerHTML = s; }\nexport default render;\n",
        "const s = location.hash;\nwindow.render = function () { el.innerHTML = s; };\n",
        "const s = location.hash;\nwindow.app.render = () => { el.innerHTML = s; };\n",
        "const s = location.hash;\nmodule.exports.render = function () { el.innerHTML = s; };\n",
        "const s = location.hash;\nexports.render = function () { el.innerHTML = s; };\n",
        "const s = location.hash;\nmodule.exports = { render() { el.innerHTML = s; } };\n",
        # a global function of a classic script, also when it is handed to unknown code
        "const s = location.hash;\nfunction render() { el.innerHTML = s; }\nregister(render);\n",
        "const s = location.hash.slice(1);\nexport function render() { el.innerHTML = s; }\n",
        "const { hash: s } = location;\nexport function render() { el.innerHTML = s; }\n",
    ],
)
def test_const_module_source_reaches_an_uncalled_function_confirmed(source: str) -> None:
    flows, context = _analyze(source)

    assert [_summary(flow) for flow in flows] == [
        (1, 2, "location", "innerhtml=", "confirmed", None)
    ]
    assert flows[0].metadata["confirmed"] is True
    assert "provenance-assumed" not in flows[0].tags
    assert _taint_events(context) == []


def test_location_alias_is_read_when_the_function_runs() -> None:
    flows = _flows("const loc = location;\nexport function render() { el.innerHTML = loc.hash; }\n")

    assert [_summary(flow) for flow in flows] == [
        (1, 2, "location", "innerhtml=", "confirmed", None)
    ]


@pytest.mark.parametrize(
    ("declaration", "kind"),
    [
        ("const r = document.referrer;", "referrer"),
        ("const c = document.cookie;", "cookie"),
        ("const n = window.name;", "window_name"),
    ],
)
def test_other_module_level_source_kinds(declaration: str, kind: str) -> None:
    name = declaration.split()[1]
    flows = _flows(f"{declaration}\nexport function render() {{ el.innerHTML = {name}; }}\n")

    assert [(flow.metadata["source_kind"], flow.metadata["evidence"]) for flow in flows] == [
        (kind, "confirmed")
    ]


def test_code_sink_in_an_uncalled_function() -> None:
    flows = _flows("const code = location.hash.slice(1);\nexport function run() { eval(code); }\n")

    assert [(flow.metadata["sink"], flow.metadata["evidence"]) for flow in flows] == [
        ("eval()", "confirmed")
    ]


# ----------------------------------------------------------------- writable state: probable


@pytest.mark.parametrize(
    "source",
    [
        "let s = location.hash;\nexport function render() { el.innerHTML = s; }\n",
        "var s = location.hash;\nfunction render() { el.innerHTML = s; }\n",
        "s = location.hash;\nfunction render() { el.innerHTML = s; }\n",
        # another exported function may rewrite the binding before `render` runs
        'let s = location.hash;\nexport function render() { el.innerHTML = s; }\n'
        'export function reset() { s = ""; }\n',
    ],
)
def test_writable_module_source_is_probable_with_the_assumption(source: str) -> None:
    flows = _flows(source)

    assert [_summary(flow) for flow in flows] == [
        (1, 2, "location", "innerhtml=", "probable", [_ASSUMPTION])
    ]
    assert flows[0].confidence.value in {"low", "medium"}
    assert "provenance-assumed" in flows[0].tags
    assert "the writable module-level binding" in flows[0].description


def test_conditional_module_value_is_probable() -> None:
    flows = _flows(
        'let s = "";\nif (window.debug) s = location.hash;\n'
        "export function render() { el.innerHTML = s; }\n"
    )

    assert [(flow.metadata["evidence"], flow.metadata.get("provenance_assumptions")) for flow in flows] == [
        ("probable", [_ASSUMPTION])
    ]


def test_conditional_const_value_is_probable_without_the_writable_assumption() -> None:
    flows = _flows(
        'const s = window.debug ? location.hash : "";\nexport function render() { el.innerHTML = s; }\n'
    )

    assert [(flow.metadata["evidence"], flow.metadata.get("provenance_assumptions")) for flow in flows] == [
        ("probable", None)
    ]


def test_unresolved_module_eval_carries_the_eval_assumption() -> None:
    flows, context = _analyze(
        "const s = location.hash;\neval(window.code);\nexport function render() { el.innerHTML = s; }\n"
    )

    assert [(flow.metadata["evidence"], flow.metadata.get("provenance_assumptions")) for flow in flows] == [
        ("probable", ["eval_preserves_bindings"])
    ]
    assert {event["reason"] for event in _taint_events(context)} == {"eval_source_unresolved"}


# ----------------------------------------------------------------------------- negatives


@pytest.mark.parametrize(
    "source",
    [
        # a parameter or a local of the same name is a different binding
        "const s = location.hash;\nexport function render(s) { el.innerHTML = s; }\n",
        'const s = location.hash;\nexport function render() { const s = "x"; el.innerHTML = s; }\n',
        'const s = location.hash;\nexport function render() { { let s = "x"; el.innerHTML = s; } }\n',
        # overwritten or sanitized before the sink, in the function or in the module body
        'let s = location.hash;\nexport function render() { s = "x"; el.innerHTML = s; }\n',
        'let s = location.hash;\ns = "safe";\nexport function render() { el.innerHTML = s; }\n',
        "const s = DOMPurify.sanitize(location.hash);\nexport function render() { el.innerHTML = s; }\n",
        "const s = encodeURIComponent(location.hash);\nexport function render() { el.innerHTML = s; }\n",
        "const s = location.hash;\nexport function render() { el.innerHTML = encodeURIComponent(s); }\n",
        # not a sink, not a source
        "const s = location.hash;\nexport function render() { el.textContent = s; }\n",
        'const s = "static";\nexport function render() { el.innerHTML = s; }\n',
        # a same-origin location component is not an open-redirect source
        "const p = location.pathname;\nexport function go() { location.href = p; }\n",
        # the module body never completes: nothing it exports can run afterwards
        'const s = location.hash;\nthrow new Error("stop");\nexport function render() { el.innerHTML = s; }\n',
        # state of an enclosing FUNCTION is not module-level state (unchanged rule)
        "export function outer() { const s = location.hash; return function () { el.innerHTML = s; }; }\n",
    ],
)
def test_proven_negatives_stay_negative(source: str) -> None:
    flows, context = _analyze(source)

    assert flows == []
    assert _taint_events(context) == []


@pytest.mark.parametrize(
    "source",
    [
        # closures that only live in a local binding (the existing false-positive regressions
        # of test_taint_engine.py, here with an immutable `const` source as well)
        "const s = location.hash;\nconst f = () => { el.innerHTML = s; };\n",
        "const s = location.hash;\nconst f = function () { el.innerHTML = s; };\n",
        "const s = location.hash;\nconst o = { m: function () { el.innerHTML = s; } };\n",
        "const s = location.hash;\nvar f = function () { el.innerHTML = s; };\n",
        # a function of an ES module that is neither exported nor called is unreachable
        'import "./polyfill.js";\nconst s = location.hash;\nfunction render() { el.innerHTML = s; }\n',
        "const s = location.hash;\nfunction render() { el.innerHTML = s; }\nexport const x = 1;\n",
        # callbacks: handed to unknown code, or to a call that provably never runs them
        "const s = location.hash;\nregister(() => { el.innerHTML = s; });\n",
        "const s = location.hash;\n[].forEach(() => { el.innerHTML = s; });\n",
        'import setTimeout from "./scheduler";\nconst s = location.hash;\n'
        "setTimeout(() => { el.innerHTML = s; }, 10);\n",
        # a function returned by an entry point is not itself declared for external use
        "const s = location.hash;\nexport function outer() { return function () { el.innerHTML = s; }; }\n",
        # a re-export names another module's function
        'const s = location.hash;\nexport { render } from "./view.js";\n',
        # a local object that is not exported, and a non-global host object
        "const s = location.hash;\nconst app = {};\napp.render = function () { el.innerHTML = s; };\n",
        "const s = location.hash;\nlet window = {};\nwindow.render = function () { el.innerHTML = s; };\n",
    ],
)
def test_functions_not_declared_for_external_use_keep_the_previous_rule(source: str) -> None:
    assert _flows(source) == []


def test_function_the_module_body_runs_keeps_its_call_site_verdict() -> None:
    # `render` runs while `s` is still clean; it is not seeded with the later value.
    flows = _flows(
        'var s = "";\nfunction render() { el.innerHTML = s; }\nrender();\ns = location.hash;\n'
    )

    assert flows == []


def test_function_the_module_body_registers_keeps_its_listener_verdict() -> None:
    flows = _flows(
        'const s = location.hash;\ndocument.addEventListener("click", () => { el.innerHTML = s; });\n'
    )

    assert [(flow.metadata["evidence"], flow.metadata.get("provenance_assumptions")) for flow in flows] == [
        ("probable", None)
    ]


def test_cut_module_body_seeds_nothing(monkeypatch: pytest.MonkeyPatch) -> None:
    source = (
        "const s = location.hash;\n"
        + "".join(f"var v{index} = {index};\n" for index in range(40))
        + "export function render() { el.innerHTML = s; }\n"
    )
    monkeypatch.setattr(taint_module, "_MAX_WORK", 30)

    flows, context = _analyze(source)

    assert [flow for flow in flows if flow.metadata["sink"] == "innerhtml="] == []
    assert "taint_analysis_budget_exhausted" in {event["reason"] for event in _taint_events(context)}


def test_module_state_binding_bound_is_disclosed(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(taint_module, "_MAX_MODULE_STATE_BINDINGS", 1)

    flows, context = _analyze(
        "const a = location.hash;\nconst b = document.referrer;\n"
        "export function render() { el.innerHTML = a; el.outerHTML = b; }\n"
    )

    assert [(flow.metadata["source_kind"], flow.metadata["sink"]) for flow in flows] == [
        ("location", "innerhtml=")
    ]
    events = [
        event for event in _taint_events(context)
        if event["reason"] == "taint_module_state_binding_limit"
    ]
    assert len(events) == 1
    assert events[0]["bindings_omitted"] == 1
    assert events[0]["max_module_state_bindings"] == 1
    assert not events[0].get("coverage_preserved")


def test_flows_inside_the_function_are_unchanged() -> None:
    # A direct source read inside the function was already an entry flow; module state adds the
    # second sink only.
    flows = _flows(
        "const s = location.hash;\n"
        "export function render() { el.innerHTML = location.search; el.outerHTML = s; }\n"
    )

    assert sorted((flow.metadata["source_line"], flow.metadata["sink"]) for flow in flows) == [
        (1, "outerhtml="),
        (2, "innerhtml="),
    ]


# ------------------------------------------------------------------------ cross-module facts


def _import_sinks(source: str) -> list[dict[str, Any]]:
    facts = _analyze(source, "view.js")[1].metadata.get(MODULE_FACTS_METADATA_KEY)
    return list((facts or {}).get("import_sinks", []))


def test_import_read_in_an_uncalled_function_is_recorded() -> None:
    sinks = _import_sinks(
        'import { selected } from "./origin.js";\n'
        'export function render() { document.getElementById("p").innerHTML = selected; }\n'
    )

    assert [
        (sink["imported"], sink["sink"], sink["sink_line"], sink["approximate"], sink["assumptions"])
        for sink in sinks
    ] == [("selected", "innerhtml=", 2, False, [])]


@pytest.mark.parametrize(
    "source",
    [
        'import { v } from "./m.js";\nexport function render(v) { el.innerHTML = v; }\n',
        'import { v } from "./m.js";\nexport function render() { el.innerHTML = DOMPurify.sanitize(v); }\n',
        'import { v } from "./m.js";\nexport function render() { el.textContent = v; }\n',
        'import { v } from "./m.js";\nthrow 0;\nexport function render() { el.innerHTML = v; }\n',
    ],
)
def test_import_negatives_in_uncalled_functions(source: str) -> None:
    assert _import_sinks(source) == []


def test_imports_read_in_an_entry_point_cost_one_replay_each(monkeypatch: pytest.MonkeyPatch) -> None:
    runs: list[tuple[str, int]] = []
    original_run = taint_module._ModuleReplay.run
    original_entries = taint_module._ModuleReplay.run_entries

    def counting_run(self: Any, ast: dict[str, Any]) -> dict[Any, Any]:
        runs.append(("program", 0))
        return original_run(self, ast)

    def counting_entries(self: Any, program_env: dict[Any, Any], entries: Any) -> None:
        runs.append(("entries", len(entries)))
        original_entries(self, program_env, entries)

    monkeypatch.setattr(taint_module._ModuleReplay, "run", counting_run)
    monkeypatch.setattr(taint_module._ModuleReplay, "run_entries", counting_entries)

    facts = _analyze(
        'import { a, b, unused } from "./m.js";\n'
        "export function render() { el.innerHTML = a; }\n"
        "function dead() { el.innerHTML = b; }\n",
        "view.js",
    )[1].metadata[MODULE_FACTS_METADATA_KEY]

    # `a` is followed through the exported function; `b` (read only in unreachable code) and
    # `unused` cost nothing.
    assert runs == [("program", 0), ("entries", 1)]
    assert [(sink["imported"], sink["sink_line"]) for sink in facts["import_sinks"]] == [("a", 2)]


def test_uncalled_import_sink_links_like_the_single_file_flow() -> None:
    exported = _analyze("export const selected = location.hash;\n", "origin.js")[1].metadata[
        MODULE_FACTS_METADATA_KEY
    ]["exports"][0]
    sink = _import_sinks(
        'import { selected } from "./origin.js";\nexport function render() { el.innerHTML = selected; }\n'
    )[0]

    flow = TaintFlowDetector.cross_module_flow(exported, sink, source_module="origin.js")

    assert flow is not None
    assert (flow.metadata["evidence"], flow.metadata["source_kind"], flow.line) == (
        "confirmed",
        "location",
        2,
    )
    single = _flows("const selected = location.hash;\nexport function render() { el.innerHTML = selected; }\n")
    assert [flow.metadata["evidence"] for flow in single] == ["confirmed"]


def test_local_pipeline_links_an_exported_render_function(tmp_path: Path) -> None:
    root = tmp_path / "app"
    root.mkdir()
    (root / "origin.js").write_text("export const selected = location.hash.slice(1);\n", encoding="utf-8")
    (root / "view.js").write_text(
        'import { selected } from "./origin.js";\n'
        'export function render() { document.getElementById("panel").innerHTML = selected; }\n',
        encoding="utf-8",
    )
    config = Config(
        cache_dir=tmp_path / "cache",
        job_id="wpz-xmod",
        performance={"execution": "legacy", "workers": 1},
    )
    config.ensure_dirs()

    report = asyncio.run(
        cli._run_local_analysis(
            [str(root)], recursive=True, include_json=False, verbose=False, quiet=True, config=config,
        )
    )

    flows = [finding for finding in report.findings if finding.metadata.get("cross_module") is True]
    assert [
        (flow.evidence.file_url.rsplit("/", 1)[-1], flow.evidence.original_line, flow.metadata["evidence"])
        for flow in flows
    ] == [("view.js", 2, "confirmed")]
    assert flows[0].metadata["source_location"]["file_url"].endswith("origin.js")
