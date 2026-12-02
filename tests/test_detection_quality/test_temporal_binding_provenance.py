"""Source-ordered binding provenance regressions for typed web flows."""

from __future__ import annotations

import pytest

from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.detectors import taint as taint_module
from bundleInspector.rules.detectors.sinks import DomSinkDetector
from bundleInspector.rules.detectors.taint import TaintFlowDetector


def _analyze(source: str):
    parsed = parse_js(source)
    ir = build_ir(parsed.ast, "temporal.js", "hash")
    context = AnalysisContext(
        file_url="temporal.js",
        file_hash="hash",
        source_content=source,
    )
    return ir, context


def _flows(source: str):
    ir, context = _analyze(source)
    return list(TaintFlowDetector().match(ir, context))


def _sink_values(source: str) -> list[str]:
    ir, context = _analyze(source)
    return [
        finding.extracted_value
        for finding in DomSinkDetector().match(ir, context)
    ]


@pytest.mark.parametrize(
    ("declaration", "request_expr"),
    [
        ('let client=require("axios");', 'client.get("/api")'),
        ('let client=require("jquery");', 'client.get("/api")'),
    ],
)
def test_later_ajax_client_reassignment_does_not_erase_earlier_flow(
    declaration: str,
    request_expr: str,
) -> None:
    source = (
        f"{declaration}\n"
        f"{request_expr}.then(response=>{{out.innerHTML=response.data}});\n"
        "client=customClient;"
    )

    flows = _flows(source)

    assert len(flows) == 1
    assert flows[0].metadata["source_kind"] == "ajax_response"
    assert flows[0].metadata["sink"] == "innerhtml="
    assert flows[0].line == 2


def test_ajax_client_reassignment_before_use_kills_provenance() -> None:
    source = (
        'let client=require("axios");\n'
        "client=customClient;\n"
        'client.get("/api").then(response=>{out.innerHTML=response.data});'
    )

    assert _flows(source) == []


@pytest.mark.parametrize(
    ("declaration", "factory"),
    [
        ('let React=require("react");', "React.createElement"),
        ('let h=require("react").createElement;', "h"),
        ('let runtime=require("react/jsx-runtime");', "runtime.jsx"),
    ],
)
def test_later_react_reassignment_preserves_earlier_typed_sink(
    declaration: str,
    factory: str,
) -> None:
    binding = factory.split(".", 1)[0]
    source = (
        f"{declaration}\n"
        f'{factory}("div",{{dangerouslySetInnerHTML:{{__html:location.hash}}}});\n'
        f"{binding}=customFactory;"
    )

    flows = _flows(source)

    assert [flow.metadata["sink"] for flow in flows] == [
        "dangerouslySetInnerHTML"
    ]
    assert flows[0].line == 2
    assert _sink_values(source).count("dangerouslySetInnerHTML") == 1


@pytest.mark.parametrize(
    ("declaration", "factory"),
    [
        ('let React=require("react");', "React.createElement"),
        ('let h=require("react").createElement;', "h"),
        ('let runtime=require("react/jsx-runtime");', "runtime.jsx"),
    ],
)
def test_react_reassignment_before_use_suppresses_typed_sink(
    declaration: str,
    factory: str,
) -> None:
    binding = factory.split(".", 1)[0]
    source = (
        f"{declaration}\n"
        f"{binding}=customFactory;\n"
        f'{factory}("div",{{dangerouslySetInnerHTML:{{__html:location.hash}}}});'
    )

    assert _flows(source) == []
    assert "dangerouslySetInnerHTML" not in _sink_values(source)


@pytest.mark.parametrize(
    ("declaration", "sanitizer"),
    [
        ('let DOMPurify=require("dompurify");', "DOMPurify.sanitize"),
        ('let clean=require("dompurify").sanitize;', "clean"),
    ],
)
def test_later_sanitizer_reassignment_does_not_taint_saved_clean_value(
    declaration: str,
    sanitizer: str,
) -> None:
    binding = sanitizer.split(".", 1)[0]
    reassignment = (
        f"{binding}=value=>value;"
        if binding == "clean"
        else f"{binding}=customSanitizer;"
    )
    source = (
        f"{declaration}\n"
        f"const safe={sanitizer}(location.hash);\n"
        f"{reassignment}\n"
        "out.innerHTML=safe;"
    )

    assert _flows(source) == []


@pytest.mark.parametrize(
    ("declaration", "sanitizer"),
    [
        ('let DOMPurify=require("dompurify");', "DOMPurify.sanitize"),
        ('let clean=require("dompurify").sanitize;', "clean"),
    ],
)
def test_sanitizer_reassignment_before_use_does_not_clean_taint(
    declaration: str,
    sanitizer: str,
) -> None:
    binding = sanitizer.split(".", 1)[0]
    reassignment = (
        f"{binding}=value=>value;"
        if binding == "clean"
        else f"{binding}=customSanitizer;"
    )
    source = (
        f"{declaration}\n"
        f"{reassignment}\n"
        f"const unsafe={sanitizer}(location.hash);\n"
        "out.innerHTML=unsafe;"
    )

    flows = _flows(source)

    assert len(flows) == 1
    assert flows[0].metadata["source_kind"] == "location"
    assert flows[0].line == 4


def test_dormant_sibling_assignment_does_not_kill_outer_ajax_binding() -> None:
    source = (
        'let client=require("axios");\n'
        "function mutate(){client=customClient}\n"
        'client.get("/api").then(response=>{out.innerHTML=response.data});'
    )

    flows = _flows(source)

    assert len(flows) == 1
    assert flows[0].line == 3


def test_same_function_assignment_kills_captured_ajax_binding() -> None:
    source = (
        'let client=require("axios");\n'
        "function request(){\n"
        "  client=customClient;\n"
        '  client.get("/api").then(response=>{out.innerHTML=response.data});\n'
        "}"
    )

    assert _flows(source) == []


def test_shadowed_react_binding_does_not_inherit_outer_provenance() -> None:
    source = (
        'let React=require("react");\n'
        "function shadow(React){\n"
        '  React.createElement("div",{dangerouslySetInnerHTML:{__html:location.hash}});\n'
        "}\n"
        'React.createElement("div",{dangerouslySetInnerHTML:{__html:location.hash}});\n'
        "React=customFactory;"
    )

    flows = _flows(source)

    assert [flow.line for flow in flows] == [5]
    assert _sink_values(source).count("dangerouslySetInnerHTML") == 1


def test_shadowed_sanitizer_is_untrusted_without_affecting_outer_clean_value() -> None:
    source = (
        'let DOMPurify=require("dompurify");\n'
        "function shadow(DOMPurify){\n"
        "  const unsafe=DOMPurify.sanitize(location.hash);\n"
        "  inner.innerHTML=unsafe;\n"
        "}\n"
        "const safe=DOMPurify.sanitize(location.hash);\n"
        "DOMPurify=customSanitizer;\n"
        "outer.innerHTML=safe;"
    )

    flows = _flows(source)

    assert [flow.line for flow in flows] == [4]


@pytest.mark.parametrize(
    ("before", "after"),
    [
        (
            'axios.get("/api").then(response=>{out.innerHTML=response.data});',
            "axios=customClient;",
        ),
        (
            'React.createElement("div",{dangerouslySetInnerHTML:{__html:location.hash}});',
            "React=customFactory;",
        ),
        (
            "const safe=DOMPurify.sanitize(location.hash);",
            "DOMPurify=customSanitizer;out.innerHTML=safe;",
        ),
    ],
)
def test_global_typed_provenance_is_temporal(
    before: str,
    after: str,
) -> None:
    forward = f"{before}\n{after}"
    inverse = f"{after.split(';', 1)[0]};\n{before}"

    if before.startswith("const safe"):
        assert _flows(forward) == []
        inverse = (
            "DOMPurify=customSanitizer;\n"
            "const safe=DOMPurify.sanitize(location.hash);\n"
            "out.innerHTML=safe;"
        )
        assert _flows(inverse)
    else:
        assert _flows(forward)
        assert _flows(inverse) == []
        if before.startswith("React"):
            assert "dangerouslySetInnerHTML" in _sink_values(forward)
            assert "dangerouslySetInnerHTML" not in _sink_values(inverse)


@pytest.mark.parametrize(
    ("call_before_kill", "expect_flow"),
    [
        (True, True),
        (False, False),
    ],
)
def test_direct_closure_call_uses_caller_time_for_react_provenance(
    call_before_kill: bool,
    expect_flow: bool,
) -> None:
    call_and_kill = (
        "render();\nReact=customFactory;"
        if call_before_kill
        else "React=customFactory;\nrender();"
    )
    source = (
        'let React=require("react");\n'
        f"{call_and_kill}\n"
        "function render(){"
        'React.createElement("div",{dangerouslySetInnerHTML:{__html:location.hash}})'
        "}"
    )

    assert bool(_flows(source)) is expect_flow
    assert (
        "dangerouslySetInnerHTML" in _sink_values(source)
    ) is expect_flow


@pytest.mark.parametrize(
    ("call_before_kill", "expect_flow"),
    [
        (True, True),
        (False, False),
    ],
)
def test_direct_closure_call_uses_caller_time_for_ajax_provenance(
    call_before_kill: bool,
    expect_flow: bool,
) -> None:
    call_and_kill = (
        "render();\nclient=customClient;"
        if call_before_kill
        else "client=customClient;\nrender();"
    )
    source = (
        'let client=require("axios");\n'
        f"{call_and_kill}\n"
        "function render(){"
        'client.get("/api").then(r=>out.innerHTML=r.data)'
        "}"
    )

    assert bool(_flows(source)) is expect_flow


@pytest.mark.parametrize(
    ("call_before_kill", "expect_flow"),
    [
        (True, True),
        (False, False),
    ],
)
def test_nested_direct_closures_propagate_each_caller_cutoff(
    call_before_kill: bool,
    expect_flow: bool,
) -> None:
    call_and_kill = (
        "outer();\nReact=customFactory;"
        if call_before_kill
        else "React=customFactory;\nouter();"
    )
    source = (
        'let React=require("react");\n'
        f"{call_and_kill}\n"
        "function outer(){inner()}\n"
        "function inner(){"
        'React.createElement("div",{dangerouslySetInnerHTML:{__html:location.hash}})'
        "}"
    )

    assert bool(_flows(source)) is expect_flow
    assert (
        "dangerouslySetInnerHTML" in _sink_values(source)
    ) is expect_flow


def test_any_valid_direct_invocation_preserves_a_real_closure_flow() -> None:
    source = (
        'let client=require("axios");\n'
        "render();\n"
        "client=customClient;\n"
        "render();\n"
        "function render(){"
        'client.get("/api").then(r=>out.innerHTML=r.data)'
        "}"
    )

    assert len(_flows(source)) == 1


def test_uninvoked_closure_does_not_confirm_outer_protocol_provenance() -> None:
    source = (
        'let client=require("axios");\n'
        "function externallyInvoked(){"
        'client.get("/api").then(r=>out.innerHTML=r.data)'
        "}"
    )

    assert _flows(source) == []


def test_protocol_origin_inside_the_analyzed_function_remains_confirmed() -> None:
    source = (
        "function externallyInvoked(){"
        'let client=require("axios");'
        'client.get("/api").then(r=>out.innerHTML=r.data)'
        "}"
    )

    assert len(_flows(source)) == 1


@pytest.mark.parametrize(
    "source",
    [
        'function f(target){target.setAttribute("src",location.hash)}',
        "function f(frame){frame.srcdoc=location.hash}",
        "function f(node){node.innerHTML=location.hash}",
        "function f(el){el.outerHTML=location.hash}",
    ],
)
def test_conventional_parameter_names_are_not_dom_receiver_provenance(
    source: str,
) -> None:
    assert _flows(source) == []
    assert _sink_values(source) == []


@pytest.mark.parametrize(
    "source",
    [
        (
            # (a URL attribute: the value must control the URL's start -- WP-Z Z-7; a bare
            # `location.hash` is a same-document fragment reference)
            "function f(){const target=document.querySelector('iframe');"
            'target.setAttribute("src",location.hash.slice(1))}'
        ),
        (
            "function f(){const frame=document.createElement('iframe');"
            "frame.srcdoc=location.hash}"
        ),
        "function f(event){event.target.srcdoc=location.hash}",
        "function f({target}){target.srcdoc=location.hash}",
        "frame.srcdoc=location.hash",
    ],
)
def test_typed_or_unshadowed_global_dom_receivers_remain_detected(
    source: str,
) -> None:
    assert _flows(source)
    assert _sink_values(source)


def test_browser_named_element_global_dom_receiver_remains_detected() -> None:
    source = "governancePane.innerHTML=location.hash"

    assert _flows(source)
    assert _sink_values(source)


@pytest.mark.parametrize(
    "source",
    [
        (
            "function render(governancePane){"
            "governancePane.innerHTML=location.hash"
            "}"
        ),
        (
            "function render(){"
            "const governancePane={};"
            "governancePane.innerHTML=location.hash"
            "}"
        ),
    ],
)
def test_browser_named_element_fallback_rejects_declared_receivers(
    source: str,
) -> None:
    assert _flows(source) == []
    assert _sink_values(source) == []


def test_local_event_shaped_object_is_not_event_provenance() -> None:
    source = (
        "const event={target:{}};"
        "event.target.srcdoc=location.hash"
    )

    assert _flows(source) == []
    assert _sink_values(source) == []


def test_event_named_unknown_values_do_not_gain_dom_input_provenance() -> None:
    value_source = (
        "const event=getConfig();"
        "document.body.innerHTML=event.target.value"
    )
    receiver = (
        "const event=getConfig();"
        "event.currentTarget.srcdoc=location.hash"
    )
    undeclared_receiver = "event.target.srcdoc=location.hash"

    assert _flows(value_source) == []
    assert _flows(receiver) == []
    assert _sink_values(receiver) == []
    assert _flows(undeclared_receiver) == []
    assert _sink_values(undeclared_receiver) == []


@pytest.mark.parametrize(
    "source",
    [
        "function onMessage(event){event.target.srcdoc=location.hash}",
        (
            'const event=new Event("message");'
            "event.target.srcdoc=location.hash"
        ),
        (
            'const event=new CustomEvent("message");'
            "event.currentTarget.srcdoc=location.hash"
        ),
    ],
)
def test_typed_event_provenance_preserves_event_target_sinks(
    source: str,
) -> None:
    assert _flows(source)
    assert _sink_values(source) == ["srcdoc="]


@pytest.mark.parametrize(
    ("source", "sink"),
    [
        (
            'button.addEventListener("input",payload=>{'
            "payload.target.srcdoc=location.hash"
            "})",
            "srcdoc=",
        ),
        (
            "function handle(payload){"
            "payload.currentTarget.srcdoc=location.hash"
            "}"
            'button.addEventListener("input",handle)',
            "srcdoc=",
        ),
        (
            'button.addEventListener("input",({target:field})=>{'
            "field.srcdoc=location.hash"
            "})",
            "srcdoc=",
        ),
        (
            'button.addEventListener("input",payload=>{'
            "document.body.innerHTML=payload.target.value"
            "})",
            "innerHTML=",
        ),
    ],
)
def test_registered_event_markers_flow_through_exact_target_members(
    source: str,
    sink: str,
) -> None:
    flows = _flows(source)

    assert flows
    assert sink.lower() in {
        str(flow.metadata["sink"]).lower()
        for flow in flows
    }
    assert sink in _sink_values(source)


def test_event_object_kill_and_reacquisition_are_source_ordered() -> None:
    killed = (
        'let event=new Event("message");'
        "event={target:{}};"
        "event.target.srcdoc=location.hash"
    )
    reacquired = (
        'let event=new Event("message");'
        "event={target:{}};"
        'event=new Event("message");'
        "event.target.srcdoc=location.hash"
    )

    assert _flows(killed) == []
    assert _sink_values(killed) == []
    assert _flows(reacquired)
    assert _sink_values(reacquired) == ["srcdoc="]


@pytest.mark.parametrize(
    "source",
    [
        (
            "function render(event={target:{}}){"
            "event.target.srcdoc=location.hash"
            "} render()"
        ),
        (
            "function render({target}={target:{}}){"
            "target.srcdoc=location.hash"
            "} render()"
        ),
        (
            "function render(event=getFallback()){"
            "event.target.srcdoc=location.hash"
            "} render()"
        ),
        (
            "function render({target}=getFallback()){"
            "target.srcdoc=location.hash"
            "} render()"
        ),
    ],
)
def test_plain_object_parameter_defaults_are_not_event_provenance(
    source: str,
) -> None:
    assert _flows(source) == []
    assert _sink_values(source) == []


@pytest.mark.parametrize(
    "source",
    [
        (
            'function render(payload=new Event("message")){'
            "payload.target.srcdoc=location.hash"
            "}"
        ),
        (
            "function render(target=document.body){"
            "target.srcdoc=location.hash"
            "}"
        ),
        (
            "function render({target}={target:document.body}){"
            "target.srcdoc=location.hash"
            "}"
        ),
    ],
)
def test_explicit_parameter_defaults_preserve_typed_dom_provenance(
    source: str,
) -> None:
    assert _flows(source)
    assert _sink_values(source) == ["srcdoc="]


def test_direct_arguments_override_parameter_event_defaults_exactly() -> None:
    typed_default_overridden = (
        'function render(payload=new Event("input")){'
        "payload.target.srcdoc=location.hash"
        "}"
        "render({target:{}})"
    )
    conventional_parameter_overridden = (
        "function render(event){"
        "event.target.srcdoc=location.hash"
        "}"
        "render({target:{}})"
    )
    typed_event_argument = (
        "function render(payload={target:{}}){"
        "payload.currentTarget.srcdoc=location.hash"
        "}"
        'render(new Event("input"))'
    )
    typed_dom_argument = (
        "function render(payload={}){"
        "payload.srcdoc=location.hash"
        "}"
        "render(document.body)"
    )
    typed_destructured_argument = (
        "function render({target}={target:{}}){"
        "target.srcdoc=location.hash"
        "}"
        "render({target:document.body})"
    )

    for source in (
        typed_default_overridden,
        conventional_parameter_overridden,
    ):
        assert _flows(source) == []
        assert _sink_values(source) == []
    for source in (
        typed_event_argument,
        typed_dom_argument,
        typed_destructured_argument,
    ):
        assert _flows(source)
        assert _sink_values(source) == ["srcdoc="]


@pytest.mark.parametrize(
    "source",
    [
        (
            'button.addEventListener("click",'
            "function(event={target:{}}){"
            "event.target.srcdoc=location.hash"
            "})"
        ),
        (
            "function render({target}={target:{}}){"
            "target.srcdoc=location.hash"
            "}"
            'button.addEventListener("click",render)'
        ),
    ],
)
def test_registered_event_callbacks_override_plain_object_defaults(
    source: str,
) -> None:
    assert _flows(source)
    assert _sink_values(source) == ["srcdoc="]


@pytest.mark.parametrize(
    "argument",
    [
        "",
        "null",
        "undefined",
        "void 0",
        "getConfig()",
    ],
)
def test_direct_calls_do_not_invent_conventional_event_arguments(
    argument: str,
) -> None:
    source = (
        "function render(event){"
        "event.target.srcdoc=location.hash"
        "}"
        f"render({argument})"
    )

    assert _flows(source) == []
    assert _sink_values(source) == []


@pytest.mark.parametrize("argument", ["", "undefined", "void 0"])
def test_missing_or_undefined_direct_arguments_use_typed_event_defaults(
    argument: str,
) -> None:
    source = (
        'function render(event=new Event("input")){'
        "event.target.srcdoc=location.hash"
        "}"
        f"render({argument})"
    )

    assert _flows(source)
    assert _sink_values(source) == ["srcdoc="]


@pytest.mark.parametrize("argument", ["null", "getConfig()", "{target:{}}"])
def test_nonundefined_direct_arguments_override_typed_event_defaults(
    argument: str,
) -> None:
    source = (
        'function render(event=new Event("input")){'
        "event.target.srcdoc=location.hash"
        "}"
        f"render({argument})"
    )

    assert _flows(source) == []
    assert _sink_values(source) == []


@pytest.mark.parametrize(
    "constructor",
    [
        "Event",
        "window.Event",
        "globalThis.KeyboardEvent",
        "self.PointerEvent",
    ],
)
def test_native_event_constructor_hosts_and_subtypes_are_typed(
    constructor: str,
) -> None:
    source = (
        f'const event=new {constructor}("input");'
        "event.target.srcdoc=location.hash"
    )

    assert _flows(source)
    assert _sink_values(source) == ["srcdoc="]


@pytest.mark.parametrize(
    "target",
    ["Event", "window.Event", "globalThis.Event", "self.Event"],
)
def test_shared_global_event_constructor_kill_removes_typed_provenance(
    target: str,
) -> None:
    source = (
        f"{target}=Custom;"
        'const event=new Event("input");'
        "event.target.srcdoc=location.hash"
    )

    assert _flows(source) == []
    assert _sink_values(source) == []


@pytest.mark.parametrize(
    "source",
    [
        (
            'const payload=new event("input");'
            "payload.target.srcdoc=location.hash"
        ),
        (
            'const payload=new window.event("input");'
            "payload.target.srcdoc=location.hash"
        ),
        (
            "function Event(){}"
            'const payload=new Event("input");'
            "payload.target.srcdoc=location.hash"
        ),
    ],
)
def test_event_constructor_provenance_is_case_and_shadow_exact(
    source: str,
) -> None:
    assert _flows(source) == []
    assert _sink_values(source) == []


@pytest.mark.parametrize(
    "target",
    ["Event", "window.Event", "globalThis.Event", "self.Event"],
)
def test_saved_native_event_alias_restores_shared_global_constructor(
    target: str,
) -> None:
    source = (
        "const NativeEvent=Event;"
        f"{target}=Custom;"
        f"{target}=NativeEvent;"
        'const event=new self.Event("input");'
        "event.target.srcdoc=location.hash"
    )

    assert _flows(source)
    assert _sink_values(source) == ["srcdoc="]


def test_saved_native_event_alias_and_exact_subclass_survive_global_kill() -> None:
    source = (
        "const NativeEvent=window.Event;\n"
        "class InspectorEvent extends NativeEvent {}\n"
        "globalThis.Event=Custom;\n"
        'const first=new NativeEvent("input");\n'
        'const second=new InspectorEvent("input");\n'
        "first.target.srcdoc=location.hash;\n"
        "second.currentTarget.srcdoc=location.hash"
    )

    assert len(_flows(source)) == 2
    assert _sink_values(source) == ["srcdoc=", "srcdoc="]


def test_dormant_event_functions_use_stable_program_global_state() -> None:
    killed = (
        "Event=Custom;"
        "function render(){"
        'const payload=new Event("input");'
        "payload.target.srcdoc=location.hash"
        "}"
    )
    restored = (
        "const NativeEvent=Event;"
        "Event=Custom;"
        "self.Event=NativeEvent;"
        "function render(){"
        'const payload=new window.Event("input");'
        "payload.target.srcdoc=location.hash"
        "}"
    )

    assert _flows(killed) == []
    assert _sink_values(killed) == []
    assert _flows(restored)
    assert _sink_values(restored) == ["srcdoc="]


def test_nested_dormant_event_functions_respect_unresolved_enclosing_writes() -> None:
    killed = (
        "function outer(){"
        "Event=Custom;"
        "function render(){"
        'const payload=new Event("input");'
        "payload.target.srcdoc=location.hash"
        "}"
        "}"
    )
    unaffected = (
        "function outer(){"
        "function render(){"
        'const payload=new Event("input");'
        "payload.target.srcdoc=location.hash"
        "}"
        "}"
    )

    assert _flows(killed) == []
    assert _sink_values(killed) == []
    assert _flows(unaffected)
    assert _sink_values(unaffected) == ["srcdoc="]


def test_event_global_branch_join_requires_all_paths_to_be_native() -> None:
    divergent = (
        "const NativeEvent=Event;"
        "if(flag){window.Event=Custom}else{self.Event=NativeEvent}"
        'const payload=new Event("input");'
        "payload.target.srcdoc=location.hash"
    )
    unanimous = (
        "const NativeEvent=Event;"
        "Event=Custom;"
        "if(flag){window.Event=NativeEvent}else{self.Event=NativeEvent}"
        'const payload=new globalThis.Event("input");'
        "payload.target.srcdoc=location.hash"
    )

    assert _flows(divergent) == []
    assert _sink_values(divergent) == []
    assert _flows(unanimous)
    assert _sink_values(unanimous) == ["srcdoc="]


def test_direct_callee_event_global_effects_reach_the_caller() -> None:
    killed = (
        "function replaceEvent(){window.Event=Custom}"
        "replaceEvent();"
        'const payload=new Event("input");'
        "payload.target.srcdoc=location.hash"
    )
    restored = (
        "const NativeEvent=Event;"
        "Event=Custom;"
        "function restoreEvent(){globalThis.Event=NativeEvent}"
        "restoreEvent();"
        'const payload=new self.Event("input");'
        "payload.target.srcdoc=location.hash"
    )

    assert _flows(killed) == []
    assert _sink_values(killed) == []
    assert _flows(restored)
    assert _sink_values(restored) == ["srcdoc="]


def test_direct_callee_event_branch_effects_use_all_path_join() -> None:
    unanimous = (
        "const NativeEvent=Event;"
        "Event=Custom;"
        "function restoreEvent(){"
        "if(flag){window.Event=NativeEvent}else{self.Event=NativeEvent}"
        "}"
        "restoreEvent();"
        'const payload=new Event("input");'
        "payload.target.srcdoc=location.hash"
    )
    divergent = (
        "const NativeEvent=Event;"
        "function replaceEvent(){"
        "if(flag){window.Event=Custom}else{self.Event=NativeEvent}"
        "}"
        "replaceEvent();"
        'const payload=new Event("input");'
        "payload.target.srcdoc=location.hash"
    )

    assert _flows(unanimous)
    assert _sink_values(unanimous) == ["srcdoc="]
    assert _flows(divergent) == []
    assert _sink_values(divergent) == []


def test_saved_native_event_subclass_dispatch_preserves_listener_provenance() -> None:
    source = (
        "const NativeEvent=Event;"
        "class InspectorEvent extends NativeEvent {}"
        "Event=Custom;"
        "function handle(payload={target:{}}){"
        "payload.target.srcdoc=location.hash"
        "}"
        'button.addEventListener("inspect",handle.bind(null));'
        'button.dispatchEvent(new InspectorEvent("inspect"))'
    )

    assert _flows(source)
    assert _sink_values(source) == ["srcdoc="]


@pytest.mark.parametrize(
    "registration",
    [
        (
            "function handle(payload){"
            "payload.target.srcdoc=location.hash"
            "}"
            'button.addEventListener("click",handle.bind(null))'
        ),
        (
            "const listener={handleEvent(payload){"
            "payload.currentTarget.srcdoc=location.hash"
            "}};"
            'button.addEventListener("click",listener)'
        ),
        (
            "button.onclick=function(payload){"
            "payload.target.srcdoc=location.hash"
            "}"
        ),
    ],
)
def test_exact_listener_registration_forms_seed_browser_event_provenance(
    registration: str,
) -> None:
    assert _flows(registration)
    assert _sink_values(registration) == ["srcdoc="]


def test_event_listener_objects_are_not_callable_dom_property_handlers() -> None:
    source = (
        "const listener={handleEvent(payload){"
        "payload.target.srcdoc=location.hash"
        "}};"
        "button.onclick=listener"
    )

    assert _flows(source) == []
    assert _sink_values(source) == []


def test_reassigned_handle_event_object_is_not_registered_as_listener() -> None:
    source = (
        "let listener={handleEvent(payload){"
        "payload.target.srcdoc=location.hash"
        "}};"
        "listener={};"
        'button.addEventListener("click",listener)'
    )

    assert _flows(source) == []
    assert _sink_values(source) == []


@pytest.mark.parametrize(
    "listener",
    [
        (
            "class Listener{handleEvent(payload){"
            "payload.target.srcdoc=location.hash"
            "}}"
            "const listener=new Listener();"
            'button.addEventListener("click",listener)'
        ),
        (
            "const original={handleEvent(payload){"
            "payload.target.srcdoc=location.hash"
            "}};"
            "const listener=original;"
            'button.addEventListener("click",listener)'
        ),
    ],
)
def test_exact_handle_event_class_and_object_aliases_are_listeners(
    listener: str,
) -> None:
    assert _flows(listener)
    assert _sink_values(listener) == ["srcdoc="]


def test_handle_event_member_reassignment_kills_listener_provenance() -> None:
    source = (
        "const listener={handleEvent(payload){"
        "payload.target.srcdoc=location.hash"
        "}};"
        "listener.handleEvent=function(clean){};"
        'button.addEventListener("click",listener)'
    )

    assert _flows(source) == []
    assert _sink_values(source) == []


def test_saved_handle_event_member_restoration_recovers_listener_provenance() -> None:
    source = (
        "const listener={handleEvent(payload){"
        "payload.target.srcdoc=location.hash"
        "}};"
        "const saved=listener.handleEvent;"
        "listener.handleEvent=function(clean){};"
        "listener.handleEvent=saved;"
        'button.addEventListener("click",listener)'
    )

    assert _flows(source)
    assert _sink_values(source) == ["srcdoc="]


def test_dynamic_and_bare_global_event_listener_registration_is_typed() -> None:
    dynamic = (
        "const type=getType();"
        "button.addEventListener(type,payload=>{"
        "payload.target.srcdoc=location.hash"
        "})"
    )
    bare_global = (
        'addEventListener("click",payload=>{'
        "payload.target.srcdoc=location.hash"
        "})"
    )

    assert _flows(dynamic)
    assert _sink_values(dynamic) == ["srcdoc="]
    assert _flows(bare_global)
    assert _sink_values(bare_global) == ["srcdoc="]


def test_custom_add_event_listener_receiver_is_not_browser_provenance() -> None:
    source = (
        "const bus={addEventListener(type,callback){}};"
        'bus.addEventListener("click",payload=>{'
        "payload.target.srcdoc=location.hash"
        "})"
    )

    assert _flows(source) == []
    assert _sink_values(source) == []


@pytest.mark.parametrize(
    "invocation",
    [
        "const bound=render.bind(null,{target:{}});bound();",
        "const args=getArgs();render(...args);",
    ],
)
def test_bound_clean_or_spread_unknown_calls_do_not_inherit_event_default(
    invocation: str,
) -> None:
    source = (
        'function render(payload=new Event("input")){'
        "payload.target.srcdoc=location.hash"
        "}"
        + invocation
    )

    assert _flows(source) == []
    assert _sink_values(source) == []


@pytest.mark.parametrize(
    "source",
    [
        (
            "function render(flag){"
            "if(flag){Event=Custom;return}"
            'const payload=new Event("input");'
            "payload.target.srcdoc=location.hash"
            "}"
        ),
        (
            "function kill(){if(false){Event=Custom}}"
            "kill();"
            'const payload=new Event("input");'
            "payload.target.srcdoc=location.hash"
        ),
        (
            "function kill(){Event=Custom}"
            "function unreachable(){return;kill()}"
            "unreachable();"
            'const payload=new Event("input");'
            "payload.target.srcdoc=location.hash"
        ),
    ],
)
def test_event_control_flow_ignores_non_fallthrough_or_unreachable_kills(
    source: str,
) -> None:
    assert _flows(source)
    assert _sink_values(source) == ["srcdoc="]


@pytest.mark.parametrize("operator", ["||=", "??="])
def test_truthy_native_event_logical_assignment_preserves_constructor(
    operator: str,
) -> None:
    source = (
        f"window.Event {operator} Custom;"
        'const payload=new Event("input");'
        "payload.target.srcdoc=location.hash"
    )

    assert _flows(source)
    assert _sink_values(source) == ["srcdoc="]


@pytest.mark.parametrize(
    "mutation",
    [
        "delete window.Event;",
        'Object.defineProperty(window,"Event",{value:Custom});',
    ],
)
def test_standard_global_event_mutations_kill_native_provenance(
    mutation: str,
) -> None:
    source = (
        mutation
        + 'const payload=new Event("input");'
        + "payload.target.srcdoc=location.hash"
    )

    assert _flows(source) == []
    assert _sink_values(source) == []


@pytest.mark.parametrize(
    ("mutation", "expected"),
    [
        ("({Event}={Event:Custom});", False),
        ("[window.Event]=[Custom];", False),
        (
            "const NativeEvent=Event;"
            "Event=Custom;"
            "({Event}={Event:NativeEvent});",
            True,
        ),
        (
            "const NativeEvent=Event;"
            "Event=Custom;"
            "({Event:globalThis.Event}={Event:NativeEvent});",
            True,
        ),
    ],
)
def test_global_event_destructuring_updates_shared_constructor_slot(
    mutation: str,
    expected: bool,
) -> None:
    source = (
        mutation
        + 'const payload=new self.Event("input");'
        + "payload.target.srcdoc=location.hash"
    )

    assert bool(_flows(source)) is expected
    assert bool(_sink_values(source)) is expected


@pytest.mark.parametrize(
    ("prefix", "constructor", "expected"),
    [
        ("const host=window;", "host.Event", True),
        ("const host=window;host.Event=Custom;", "host.Event", False),
        ("const host=window;host.Event=Custom;", "Event", False),
    ],
)
def test_exact_browser_host_alias_shares_event_constructor_state(
    prefix: str,
    constructor: str,
    expected: bool,
) -> None:
    source = (
        prefix
        + f'const payload=new {constructor}("input");'
        + "payload.target.srcdoc=location.hash"
    )

    assert bool(_flows(source)) is expected
    assert bool(_sink_values(source)) is expected


@pytest.mark.parametrize(
    "source",
    [
        (
            "const listener={handleevent(payload){"
            "payload.target.srcdoc=location.hash"
            "}};"
            'button.addEventListener("click",listener)'
        ),
        (
            "const listener={HandleEvent(payload){"
            "payload.target.srcdoc=location.hash"
            "}};"
            'button.addEventListener("click",listener)'
        ),
        (
            'button.addEventlistener("click",payload=>{'
            "payload.target.srcdoc=location.hash"
            "})"
        ),
        (
            'button.ADDEVENTLISTENER("click",payload=>{'
            "payload.target.srcdoc=location.hash"
            "})"
        ),
        (
            "button.onClick=payload=>{"
            "payload.target.srcdoc=location.hash"
            "}"
        ),
    ],
)
def test_dom_event_api_names_are_case_sensitive(source: str) -> None:
    assert _flows(source) == []
    assert _sink_values(source) == []


@pytest.mark.parametrize(
    ("event_type", "expected"),
    [
        ("message", True),
        ("MESSAGE", False),
    ],
)
def test_postmessage_event_type_is_case_sensitive(
    event_type: str,
    expected: bool,
) -> None:
    source = (
        f'addEventListener("{event_type}",payload=>{{'
        "box.innerHTML=payload.data"
        "})"
    )

    assert bool(_flows(source)) is expected


@pytest.mark.parametrize(
    ("receiver", "expected"),
    [
        ("button", True),
        ("Button", False),
        ("window", True),
        ("Window", False),
    ],
)
def test_browser_event_receiver_names_are_case_sensitive(
    receiver: str,
    expected: bool,
) -> None:
    source = (
        f'{receiver}.addEventListener("click",payload=>{{'
        "payload.target.srcdoc=location.hash"
        "})"
    )

    assert bool(_flows(source)) is expected
    assert bool(_sink_values(source)) is expected


@pytest.mark.parametrize(
    ("mutation", "expected"),
    [
        ("flag?(Event=Custom):(Event=NativeEvent);", False),
        ("flag?(Event=NativeEvent):(Event=NativeEvent);", True),
        ("flag&&(Event=NativeEvent);", False),
        (
            "switch(mode){"
            "case 1:Event=Custom;break;"
            "default:Event=NativeEvent"
            "}",
            False,
        ),
        (
            "switch(mode){"
            "case 1:Event=NativeEvent;break;"
            "default:Event=NativeEvent"
            "}",
            True,
        ),
        ("try{Event=Custom}catch(error){Event=NativeEvent}", False),
        ("try{Event=Custom}finally{Event=NativeEvent}", True),
        ("while(flag){Event=NativeEvent}", False),
    ],
)
def test_event_global_control_flow_requires_native_on_every_fallthrough_path(
    mutation: str,
    expected: bool,
) -> None:
    source = (
        "const NativeEvent=Event;"
        "Event=Custom;"
        + mutation
        + 'const payload=new Event("input");'
        + "payload.target.srcdoc=location.hash"
    )

    assert bool(_flows(source)) is expected
    assert bool(_sink_values(source)) is expected


@pytest.mark.parametrize(
    ("acquisition", "factory"),
    [
        ('({default:React}=require("react"))', "React.createElement"),
        ('({createElement:h}=require("react"))', "h"),
        ('({jsx}=require("react/jsx-runtime"))', "jsx"),
    ],
)
def test_react_destructuring_assignment_acquires_exact_provenance(
    acquisition: str,
    factory: str,
) -> None:
    source = (
        f"let {factory.split('.', 1)[0]};"
        f"{acquisition};"
        f'{factory}("div",'
        "{dangerouslySetInnerHTML:{__html:location.hash}})"
    )

    assert [flow.metadata["sink"] for flow in _flows(source)] == [
        "dangerouslySetInnerHTML"
    ]
    assert _sink_values(source) == ["dangerouslySetInnerHTML"]


@pytest.mark.parametrize(
    ("acquisition", "factory"),
    [
        ('({default:React}=require("react"))', "React.createElement"),
        ('({createElement:h}=require("react"))', "h"),
        ('({jsx}=require("react/jsx-runtime"))', "jsx"),
    ],
)
def test_react_destructuring_assignment_kill_and_reacquisition_are_temporal(
    acquisition: str,
    factory: str,
) -> None:
    binding = factory.split(".", 1)[0]
    killed = (
        f"let {binding};{acquisition};{binding}=customFactory;"
        f'{factory}("div",'
        "{dangerouslySetInnerHTML:{__html:location.hash}})"
    )
    reacquired = (
        f"let {binding};{acquisition};{binding}=customFactory;{acquisition};"
        f'{factory}("div",'
        "{dangerouslySetInnerHTML:{__html:location.hash}})"
    )

    assert _flows(killed) == []
    assert _sink_values(killed) == []
    assert _flows(reacquired)
    assert _sink_values(reacquired) == ["dangerouslySetInnerHTML"]


@pytest.mark.parametrize(
    "source",
    [
        (
            'let React;({default:React}=require("custom-react"));'
            'React.createElement("div",'
            "{dangerouslySetInnerHTML:{__html:location.hash}})"
        ),
        (
            "function render(require){"
            'let React;({default:React}=require("react"));'
            'React.createElement("div",'
            "{dangerouslySetInnerHTML:{__html:location.hash}})"
            "}"
        ),
        (
            "const local={createElement:customFactory};"
            "let h;({createElement:h}=local);"
            'h("div",{dangerouslySetInnerHTML:{__html:location.hash}})'
        ),
    ],
)
def test_react_destructuring_assignment_rejects_custom_or_shadowed_sources(
    source: str,
) -> None:
    assert _flows(source) == []
    assert _sink_values(source) == []


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        (
            'let frame=document.createElement("iframe");'
            "frame.srcdoc=location.hash;"
            "frame=customFrame",
            True,
        ),
        (
            'let frame=document.createElement("iframe");'
            "frame=customFrame;"
            'frame=document.createElement("iframe");'
            "frame.srcdoc=location.hash",
            True,
        ),
        (
            'let frame=document.createElement("iframe");'
            "frame=customFrame;"
            "frame.srcdoc=location.hash",
            False,
        ),
    ],
)
def test_standalone_dom_receiver_provenance_is_source_ordered(
    source: str,
    expected: bool,
) -> None:
    assert bool(_flows(source)) is expected
    assert bool(_sink_values(source)) is expected


@pytest.mark.parametrize(
    "source",
    [
        (
            "let client;"
            'client=require("axios");'
            'client.get("/api").then(r=>out.innerHTML=r.data)'
        ),
        (
            'let client=require("axios");'
            "client=customClient;"
            'client=require("axios");'
            'client.get("/api").then(r=>out.innerHTML=r.data)'
        ),
    ],
)
def test_ajax_require_assignment_acquires_typed_provenance(
    source: str,
) -> None:
    flows = _flows(source)

    assert len(flows) == 1
    assert flows[0].metadata["source_kind"] == "ajax_response"
    assert flows[0].metadata["sink"] == "innerhtml="


@pytest.mark.parametrize(
    "source",
    [
        (
            "let client;"
            "client=customClient;"
            'client.get("/api").then(r=>out.innerHTML=r.data)'
        ),
        (
            "function request(require){"
            "let client;"
            'client=require("axios");'
            'client.get("/api").then(r=>out.innerHTML=r.data)'
            "}"
        ),
    ],
)
def test_custom_or_shadowed_ajax_assignment_has_no_typed_provenance(
    source: str,
) -> None:
    assert _flows(source) == []


@pytest.mark.parametrize(
    "source",
    [
        (
            "let React;"
            'React=require("react");'
            'React.createElement("div",'
            "{dangerouslySetInnerHTML:{__html:location.hash}})"
        ),
        (
            'let React=require("react");'
            "React=customFactory;"
            'React=require("react");'
            'React.createElement("div",'
            "{dangerouslySetInnerHTML:{__html:location.hash}})"
        ),
    ],
)
def test_react_require_assignment_acquires_typed_provenance(
    source: str,
) -> None:
    assert len(_flows(source)) == 1
    assert _sink_values(source) == ["dangerouslySetInnerHTML"]


@pytest.mark.parametrize(
    "source",
    [
        (
            "let React;"
            "React=customFactory;"
            'React.createElement("div",'
            "{dangerouslySetInnerHTML:{__html:location.hash}})"
        ),
        (
            "function render(require){"
            "let React;"
            'React=require("react");'
            'React.createElement("div",'
            "{dangerouslySetInnerHTML:{__html:location.hash}})"
            "}"
        ),
    ],
)
def test_custom_or_shadowed_react_assignment_has_no_typed_provenance(
    source: str,
) -> None:
    assert _flows(source) == []
    assert _sink_values(source) == []


@pytest.mark.parametrize(
    ("invocation", "call_before_kill", "expected"),
    [
        ("invoke()", True, True),
        ("invoke()", False, False),
        ("invoke.call(null)", True, True),
        ("invoke.call(null)", False, False),
    ],
)
def test_callable_aliases_preserve_exact_react_caller_cutoffs(
    invocation: str,
    call_before_kill: bool,
    expected: bool,
) -> None:
    ordered = (
        f"{invocation};\nReact=customFactory;"
        if call_before_kill
        else f"React=customFactory;\n{invocation};"
    )
    source = (
        'let React=require("react");\n'
        "const invoke=render;\n"
        f"{ordered}\n"
        "function render(){"
        'React.createElement("div",'
        "{dangerouslySetInnerHTML:{__html:location.hash}})"
        "}"
    )

    assert bool(_flows(source)) is expected
    assert bool(_sink_values(source)) is expected


@pytest.mark.parametrize(
    ("call_before_kill", "expected"),
    [
        (True, True),
        (False, False),
    ],
)
def test_nested_callable_aliases_propagate_each_caller_cutoff(
    call_before_kill: bool,
    expected: bool,
) -> None:
    ordered = (
        "invokeOuter();\nReact=customFactory;"
        if call_before_kill
        else "React=customFactory;\ninvokeOuter();"
    )
    source = (
        'let React=require("react");\n'
        "const invokeOuter=outer;\n"
        f"{ordered}\n"
        "function outer(){const invokeInner=inner;invokeInner()}\n"
        "function inner(){"
        'React.createElement("div",'
        "{dangerouslySetInnerHTML:{__html:location.hash}})"
        "}"
    )

    assert bool(_flows(source)) is expected
    assert bool(_sink_values(source)) is expected


def test_sibling_callable_alias_mutation_does_not_kill_program_alias() -> None:
    source = (
        'let React=require("react");\n'
        "let invoke=render;\n"
        "function mutate(){invoke=noop}\n"
        "invoke();\n"
        "React=customFactory;\n"
        "function noop(){}\n"
        "function render(){"
        'React.createElement("div",'
        "{dangerouslySetInnerHTML:{__html:location.hash}})"
        "}"
    )

    assert _flows(source)
    assert _sink_values(source) == ["dangerouslySetInnerHTML"]


def test_killed_callable_alias_does_not_dispatch_stale_definition() -> None:
    source = (
        'let React=require("react");\n'
        "let invoke=render;\n"
        "invoke=noop;\n"
        "invoke();\n"
        "React=customFactory;\n"
        "function noop(){}\n"
        "function render(){"
        'React.createElement("div",'
        "{dangerouslySetInnerHTML:{__html:location.hash}})"
        "}"
    )

    assert _flows(source) == []
    assert _sink_values(source) == []


def test_callable_alias_cycle_terminates_without_incompleteness() -> None:
    source = (
        'let React=require("react");\n'
        "let first,second;\n"
        "first=second;\n"
        "second=first;\n"
        "first();\n"
        "React=customFactory;\n"
        "function render(){"
        'React.createElement("div",'
        "{dangerouslySetInnerHTML:{__html:location.hash}})"
        "}"
    )
    ir, context = _analyze(source)

    assert list(DomSinkDetector().match(ir, context)) == []
    assert "analysis_incomplete" not in context.metadata


def test_callable_alias_depth_cap_is_explicitly_disclosed() -> None:
    aliases = ["const invoke0=render;"]
    aliases.extend(
        f"const invoke{index}=invoke{index - 1};"
        for index in range(1, 35)
    )
    source = (
        'let React=require("react");\n'
        f"{''.join(aliases)}\n"
        "invoke34();\n"
        "React=customFactory;\n"
        "function render(){"
        'React.createElement("div",'
        "{dangerouslySetInnerHTML:{__html:location.hash}})"
        "}"
    )
    ir, context = _analyze(source)

    assert list(DomSinkDetector().match(ir, context)) == []
    events = context.metadata["analysis_incomplete"]
    assert any(
        event["reason"] == "direct_call_alias_budget_exhausted"
        and event["alias_depth_limit"] == 32
        for event in events
    )


def test_callable_context_cap_preserves_results_and_is_disclosed() -> None:
    calls = "\n".join("render();" for _ in range(129))
    source = (
        'let React=require("react");\n'
        f"{calls}\n"
        "React=customFactory;\n"
        "function render(){"
        'React.createElement("div",'
        "{dangerouslySetInnerHTML:{__html:location.hash}})"
        "}"
    )
    ir, context = _analyze(source)

    assert [
        finding.extracted_value
        for finding in DomSinkDetector().match(ir, context)
    ] == ["dangerouslySetInnerHTML"]
    events = context.metadata["analysis_incomplete"]
    assert any(
        event["reason"] == "direct_call_context_budget_exhausted"
        and event["per_function_context_limit"] == 128
        for event in events
    )


def test_event_constructor_effect_depth_cap_is_disclosed_and_conservative() -> None:
    functions = ["function invoke0(){Event=Custom;}"]
    functions.extend(
        f"function invoke{index}(){{invoke{index - 1}();}}"
        for index in range(1, 35)
    )
    source = (
        f"{''.join(functions)}"
        "invoke34();"
        'const payload=new Event("input");'
        "payload.target.srcdoc=location.hash"
    )
    ir, context = _analyze(source)

    assert list(DomSinkDetector().match(ir, context)) == []
    events = context.metadata["analysis_incomplete"]
    assert any(
        event["reason"] == "event_constructor_effect_budget_exhausted"
        and event["effect_depth_limit"] == 32
        for event in events
    )


@pytest.mark.parametrize(
    "source",
    [
        (
            "let request=fetch;request=customTransport;"
            'request("/api/killed-fetch")'
            ".then(response=>response.text())"
            ".then(value=>out.innerHTML=value)"
        ),
        (
            "let request=axios.get;request=customTransport;"
            'request("/api/killed-axios")'
            ".then(response=>out.innerHTML=response.data)"
        ),
        (
            "let client=axios.create();client=customTransport;"
            'client({url:"/api/killed-client"})'
            ".then(response=>out.innerHTML=response.data)"
        ),
        (
            "const custom={postForm(){return Promise.resolve({data:'safe'})}};"
            'custom.postForm("/api/custom-form")'
            ".then(response=>out.innerHTML=response.data)"
        ),
        (
            "function shadowed(fetch){"
            'fetch("/api/shadowed-fetch")'
            ".then(response=>out.innerHTML=response.data)}"
        ),
        (
            "function shadowed(axios){"
            'axios.postForm("/api/shadowed-form",{})'
            ".then(response=>out.innerHTML=response.data)}"
        ),
        (
            "window.fetch=customTransport;"
            'fetch("/api/killed-global-fetch")'
            ".then(response=>out.innerHTML=response.data)"
        ),
        (
            "globalThis.axios=customTransport;"
            'axios.get("/api/killed-global-axios")'
            ".then(response=>out.innerHTML=response.data)"
        ),
        (
            "axios.get=customTransport;"
            'axios.get("/api/killed-method-member")'
            ".then(response=>out.innerHTML=response.data)"
        ),
    ],
)
def test_ajax_alias_reassignment_shadow_and_global_member_kills_abstain(
    source: str,
) -> None:
    assert _flows(source) == []


def test_saved_native_ajax_aliases_can_be_restored_after_global_member_kill() -> None:
    source = (
        "const nativeFetch=window.fetch;const nativeAxios=axios;"
        "window.fetch=customFetch;globalThis.axios=customAxios;"
        "self.fetch=nativeFetch;window.axios=nativeAxios;"
        'fetch("/api/restored-fetch")'
        ".then(response=>response.text())"
        ".then(value=>first.innerHTML=value);"
        'axios.get("/api/restored-axios")'
        ".then(response=>second.innerHTML=response.data)"
    )

    flows = _flows(source)

    assert len(flows) == 2
    assert {flow.metadata["source_kind"] for flow in flows} == {"ajax_response"}


def test_saved_axios_method_snapshot_survives_member_kill_and_can_restore() -> None:
    source = (
        "const nativeGet=axios.get;\n"
        "axios.get=customTransport;\n"
        'nativeGet("/api/saved").then(r=>first.innerHTML=r.data);\n'
        'axios.get("/api/killed").then(r=>second.innerHTML=r.data);\n'
        "axios.get=nativeGet;\n"
        'axios.get("/api/restored").then(r=>third.innerHTML=r.data);'
    )

    flows = _flows(source)

    assert [flow.line for flow in flows] == [3, 6]
    assert {flow.metadata["source_kind"] for flow in flows} == {"ajax_response"}


@pytest.mark.parametrize(
    "source",
    [
        (
            "if(flag){window.fetch=customTransport;}"
            'fetch("/api/conditional-fetch")'
            ".then(response=>response.text())"
            ".then(value=>out.innerHTML=value)"
        ),
        (
            "if(flag){globalThis.axios=customTransport;}"
            'axios.get("/api/conditional-axios")'
            ".then(response=>out.innerHTML=response.data)"
        ),
        (
            "const client=axios.create();"
            "if(flag){client.get=customTransport;}"
            'client.get("/api/conditional-method")'
            ".then(response=>out.innerHTML=response.data)"
        ),
        (
            "if(flag){window.XMLHttpRequest=CustomXHR;}"
            "const xhr=new XMLHttpRequest();"
            'xhr.open("GET","/api/conditional-constructor",false);'
            "xhr.send();out.innerHTML=xhr.responseText"
        ),
        (
            "const xhr=new XMLHttpRequest();"
            "if(flag){xhr.open=customOpen;}"
            'xhr.open("GET","/api/conditional-open",false);'
            "xhr.send();out.innerHTML=xhr.responseText"
        ),
        (
            "const xhr=new XMLHttpRequest();"
            "if(flag){xhr.send=customSend;}"
            'xhr.open("GET","/api/conditional-send",false);'
            "xhr.send();out.innerHTML=xhr.responseText"
        ),
    ],
)
def test_conditional_ajax_and_xhr_native_kills_do_not_resurrect_at_join(
    source: str,
) -> None:
    assert _flows(source) == []


@pytest.mark.parametrize(
    "source",
    [
        (
            "const nativeFetch=window.fetch;"
            "if(flag){fetch=nativeFetch}else{self.fetch=nativeFetch}"
            'fetch("/api/restored-fetch-join")'
            ".then(response=>response.text())"
            ".then(value=>out.innerHTML=value)"
        ),
        (
            "const client=axios.create();const nativeGet=client.get;"
            "if(flag){client.get=nativeGet}else{client.get=nativeGet}"
            'client.get("/api/restored-method-join")'
            ".then(response=>out.innerHTML=response.data)"
        ),
        (
            "const NativeXHR=window.XMLHttpRequest;"
            "if(flag){XMLHttpRequest=NativeXHR}else{self.XMLHttpRequest=NativeXHR}"
            "const xhr=new XMLHttpRequest();"
            'xhr.open("GET","/api/restored-constructor-join",false);'
            "xhr.send();out.innerHTML=xhr.responseText"
        ),
        (
            "const xhr=new XMLHttpRequest();const nativeSend=xhr.send;"
            "if(flag){xhr.send=nativeSend}else{xhr.send=nativeSend}"
            'xhr.open("GET","/api/restored-send-join",false);'
            "xhr.send();out.innerHTML=xhr.responseText"
        ),
    ],
)
def test_all_branch_exact_ajax_and_xhr_native_restores_survive_join(
    source: str,
) -> None:
    flows = _flows(source)

    assert len(flows) == 1
    assert flows[0].metadata["source_kind"] == "ajax_response"
    assert flows[0].metadata["confirmed"] is True


def test_non_ajax_callable_probe_does_not_evaluate_member_owner(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    detector = TaintFlowDetector()
    scope = taint_module._Scope(0, None)
    member = {
        "type": "MemberExpression",
        "computed": False,
        "object": {
            "type": "CallExpression",
            "callee": {"type": "Identifier", "name": "sideEffect"},
            "arguments": [],
        },
        "property": {"type": "Identifier", "name": "next"},
    }

    def fail_on_eval(*_args: object, **_kwargs: object) -> None:
        raise AssertionError("non-AJAX member owner was evaluated during provenance probing")

    monkeypatch.setattr(detector, "_eval", fail_on_eval)

    assert detector._ajax_callable_value(member, scope, {}, 0) is None


@pytest.mark.parametrize("property_name", ["fetch", "XMLHttpRequest"])
def test_resolved_transport_writers_never_repeat_owner_or_key_evaluation(
    monkeypatch: pytest.MonkeyPatch,
    property_name: str,
) -> None:
    detector = TaintFlowDetector()
    scope = taint_module._Scope(0, None)
    owner = {"type": "CallExpression", "role": "owner"}
    property_node = {"type": "CallExpression", "role": "property"}
    member = {
        "type": "MemberExpression",
        "computed": True,
        "object": owner,
        "property": property_node,
    }
    evaluations: list[str] = []

    def evaluate(
        node: dict[str, object],
        _scope: object,
        _env: object,
        _depth: object,
    ) -> dict[str, object]:
        role = str(node["role"])
        evaluations.append(role)
        if role == "owner":
            return {"label": taint_module._BROWSER_GLOBAL_REF}
        return {
            "label": taint_module._CONST_VALUE,
            "value": property_name,
        }

    monkeypatch.setattr(detector, "_eval", evaluate)

    target = detector._resolve_write_target(member, scope, {}, 0)
    env: dict[object, object] = {}
    detector._write_ajax_target(target, None, env, guaranteed=False)
    detector._write_xhr_target(target, None, env, guaranteed=False)

    assert evaluations == ["owner", "property"]
    slot = (
        detector._ajax_global_slot("fetch")
        if property_name == "fetch"
        else detector._xhr_constructor_slot("XMLHttpRequest")
    )
    assert env[slot] == {"label": taint_module._CLEAN_VALUE, "line": 0}


@pytest.mark.parametrize(
    "source",
    [
        (
            "const first={};const second={};let current=first;\n"
            "current.value=(current=second,location.hash);\n"
            "out.innerHTML=first.value;\n"
            "safe.innerHTML=second.value;"
        ),
        (
            'const store={};let key="first";\n'
            'store[key]=(key="second",location.hash);\n'
            "out.innerHTML=store.first;\n"
            "safe.innerHTML=store.second;"
        ),
    ],
)
def test_plain_member_write_uses_reference_resolved_before_rhs(source: str) -> None:
    assert [flow.line for flow in _flows(source)] == [3]


@pytest.mark.parametrize(
    "source",
    [
        (
            'let key="fetch";\n'
            'window[key]=(key="other",customTransport);\n'
            'fetch("/api").then(r=>r.text()).then(v=>out.innerHTML=v);'
        ),
        (
            'let key="XMLHttpRequest";\n'
            'window[key]=(key="other",CustomXHR);\n'
            "const xhr=new XMLHttpRequest();\n"
            'xhr.open("GET","/api",false);xhr.send();out.innerHTML=xhr.responseText;'
        ),
    ],
)
def test_computed_global_transport_kill_uses_pre_rhs_key(source: str) -> None:
    assert _flows(source) == []


@pytest.mark.parametrize(
    "source",
    [
        (
            "const client1=axios.create();const client2=axios.create();"
            "let current=client1;\n"
            "current.get=(current=client2,customTransport);\n"
            'client1.get("/one").then(r=>out.innerHTML=r.data);\n'
            'client2.get("/two").then(r=>safe.innerHTML=r.data);'
        ),
        (
            "const xhr1=new XMLHttpRequest();const xhr2=new XMLHttpRequest();"
            "let current=xhr1;\n"
            "current.send=(current=xhr2,customSend);\n"
            'xhr1.open("GET","/one",false);xhr1.send();'
            "out.innerHTML=xhr1.responseText;\n"
            'xhr2.open("GET","/two",false);xhr2.send();'
            "safe.innerHTML=xhr2.responseText;"
        ),
    ],
)
def test_transport_method_write_uses_pre_rhs_receiver(source: str) -> None:
    assert [flow.line for flow in _flows(source)] == [4]


@pytest.mark.parametrize("operator", ["=customTransport", ""])
def test_ajax_receiver_expression_executes_once_for_write_and_delete(
    operator: str,
) -> None:
    mutation = f"select().get{operator};" if operator else "delete select().get;"
    source = (
        "const client1=axios.create();const client2=axios.create();"
        "let current=client1;\n"
        "function select(){const selected=current;current=client2;return selected;}\n"
        f"{mutation}\n"
        'client1.get("/one").then(r=>out.innerHTML=r.data);\n'
        'client2.get("/two").then(r=>safe.innerHTML=r.data);'
    )

    assert [flow.line for flow in _flows(source)] == [5]


@pytest.mark.parametrize("operator", ["=customSend", ""])
def test_xhr_receiver_expression_executes_once_for_write_and_delete(
    operator: str,
) -> None:
    mutation = f"select().send{operator};" if operator else "delete select().send;"
    source = (
        "const xhr1=new XMLHttpRequest();const xhr2=new XMLHttpRequest();"
        "let current=xhr1;\n"
        "function select(){const selected=current;current=xhr2;return selected;}\n"
        f"{mutation}\n"
        'xhr1.open("GET","/one",false);xhr1.send();'
        "out.innerHTML=xhr1.responseText;\n"
        'xhr2.open("GET","/two",false);xhr2.send();'
        "safe.innerHTML=xhr2.responseText;"
    )

    assert [flow.line for flow in _flows(source)] == [5]


def test_compound_assignment_reads_pre_rhs_receiver_without_reexecution() -> None:
    source = (
        'const first={value:location.hash};const second={value:"safe"};'
        "let current=first;\n"
        "function select(){const selected=current;current=second;return selected}\n"
        'select().value+="suffix";\n'
        "out.innerHTML=first.value;"
    )

    assert [flow.line for flow in _flows(source)] == [4]


def test_logical_assignment_short_circuit_reads_pre_rhs_receiver() -> None:
    source = (
        'const first={value:""};const second={value:"truthy"};'
        "let current=first;\n"
        "function select(){const selected=current;current=second;return selected}\n"
        "select().value&&=location.hash;\n"
        "out.innerHTML=first.value;"
    )

    assert _flows(source) == []
