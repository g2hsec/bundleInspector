"""Provenance and negative regressions for file-upload surface detection."""

from __future__ import annotations

import pytest

from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.detectors.uploads import FileUploadDetector


def _detect(source: str):
    findings, _ = _detect_with_context(source)
    return findings


def _detect_with_context(source: str):
    ir = build_ir(parse_js(source).ast, "upload.js", "hash")
    context = AnalysisContext(
        file_url="upload.js",
        file_hash="hash",
        source_content=source,
    )
    return list(FileUploadDetector().match(ir, context)), context


def _types(source: str) -> list[str]:
    return [finding.value_type for finding in _detect(source)]


def test_plain_type_assignment_is_not_a_file_input() -> None:
    assert _types("let type = 'file';") == []


def test_text_only_formdata_is_not_a_file_upload() -> None:
    assert _types(
        "const body = new FormData(); body.append('displayName', profile.name);"
    ) == []


def test_formdata_file_or_blob_append_is_an_upload_surface() -> None:
    assert "file_upload" in _types(
        "const body = new FormData(); body.append('attachment', selectedFile);"
    )
    assert "file_upload" in _types(
        "const body = new FormData(); body.set('payload', new Blob([bytes]));"
    )
    assert "file_upload" in _types(
        "const body = new FormData(); body.append('f', selectedFile);"
    )
    assert "file_upload" in _types(
        "const body = new FormData(); body.append('part', input.files[0]);"
    )


def test_formdata_binding_reassignment_breaks_upload_provenance() -> None:
    assert _types(
        "let body = new FormData(); body = customContainer; "
        "body.append('attachment', selectedFile);"
    ) == []


def test_formdata_receiver_parameter_and_block_shadows_do_not_escape_scope() -> None:
    assert _types(
        "const body = new FormData(); "
        "function add(body) { body.append('attachment', selectedFile); }"
    ) == []
    assert _types(
        "const body = new FormData(); "
        "{ const body = customContainer; body.append('attachment', selectedFile); }"
    ) == []


def test_shadowed_formdata_constructor_is_not_the_browser_api() -> None:
    assert _types(
        "class FormData {} "
        "const body = new FormData(); body.append('attachment', selectedFile);"
    ) == []
    assert _types(
        "function build(FormData) { "
        "const body = new FormData(); body.append('attachment', selectedFile); }"
    ) == []


def test_outer_formdata_binding_remains_visible_inside_an_unshadowed_closure() -> None:
    assert "file_upload" in _types(
        "const body = new FormData(); "
        "function add() { body.append('attachment', selectedFile); }"
    )


def test_file_bearing_form_constructor_is_an_upload_surface() -> None:
    assert "file_upload" in _types(
        "function submit(form) { "
        "form.querySelector('input[type=\"file\"]'); "
        "const body = new FormData(form); return body; }"
    )
    assert "file_upload" in _types(
        "const body = new FormData("
        "document.querySelector('form:has(input[type=\"file\"])'));"
    )


def test_unrelated_formdata_does_not_promote_role_allowlist() -> None:
    findings = _detect(
        'const allowedTypes = ["admin", "editor"];\n'
        "const body = new FormData(); body.append('attachment', selectedFile);"
    )

    assert "file_upload" in [finding.value_type for finding in findings]
    assert not any(
        finding.value_type == "client_side_file_validation"
        and finding.extracted_value == "allowedTypes"
        for finding in findings
    )


def test_file_input_markup_and_compiled_props_remain_detected() -> None:
    assert "file_input" in _types('const markup = \'<input type="file" name="avatar">\';')
    assert "file_input" in _types('jsx("input", {type:"file", accept:".png"});')


def test_generic_extension_allowlist_remains_detected() -> None:
    assert "client_side_file_validation" in _types(
        'const allowedTypes = ["jpg", "png"];'
    )


def test_direct_closure_call_after_formdata_kill_is_not_an_upload() -> None:
    assert _types(
        "let body=new FormData(); "
        'function later(){body.append("attachment",selectedFile)} '
        "body=customContainer; later();"
    ) == []


def test_direct_closure_call_before_formdata_kill_is_an_upload() -> None:
    assert "file_upload" in _types(
        "let body=new FormData(); later(); body=customContainer; "
        'function later(){body.append("attachment",selectedFile)}'
    )


@pytest.mark.parametrize(
    ("call_before_kill", "expect_upload"),
    [
        (True, True),
        (False, False),
    ],
)
def test_nested_closure_calls_propagate_formdata_execution_state(
    call_before_kill: bool,
    expect_upload: bool,
) -> None:
    call_and_kill = (
        "outer(); body=customContainer;"
        if call_before_kill
        else "body=customContainer; outer();"
    )
    source = (
        f"let body=new FormData(); {call_and_kill} "
        "function outer(){inner()} "
        'function inner(){body.append("attachment",selectedFile)}'
    )

    assert ("file_upload" in _types(source)) is expect_upload


def test_one_valid_invocation_preserves_formdata_surface() -> None:
    assert "file_upload" in _types(
        "let body=new FormData(); later(); body=customContainer; later(); "
        'function later(){body.append("attachment",selectedFile)}'
    )


def test_dormant_sibling_kill_does_not_change_called_formdata_closure() -> None:
    assert "file_upload" in _types(
        "let body=new FormData(); "
        "function mutate(){body=customContainer} "
        'function later(){body.append("attachment",selectedFile)} '
        "later();"
    )


def test_same_function_kill_precedes_formdata_append() -> None:
    assert _types(
        "let body=new FormData(); "
        "function later(){body=customContainer;"
        'body.append("attachment",selectedFile)} '
        "later();"
    ) == []


def test_formdata_receiver_alias_preserves_allocation_identity() -> None:
    assert "file_upload" in _types(
        "const body=new FormData();"
        "const alias=body;"
        'alias.append("attachment",selectedFile)'
    )
    assert "file_upload" in _types(
        "let body=new FormData();"
        "const alias=body;"
        "body=customContainer;"
        'alias.append("attachment",selectedFile)'
    )


def test_formdata_receiver_alias_kill_and_reacquisition_are_temporal() -> None:
    killed = (
        "const body=new FormData();"
        "let alias=body;"
        "alias=customContainer;"
        'alias.append("attachment",selectedFile)'
    )
    reacquired = (
        "const body=new FormData();"
        "let alias=customContainer;"
        "alias=body;"
        'alias.append("attachment",selectedFile)'
    )

    assert _types(killed) == []
    assert "file_upload" in _types(reacquired)


def test_formdata_destructuring_assignment_receiver_is_source_ordered() -> None:
    positive = (
        "let body;"
        "({body}={body:new FormData()});"
        'body.append("attachment",selectedFile)'
    )
    killed = (
        "let body;"
        "({body}={body:new FormData()});"
        "body=customContainer;"
        'body.append("attachment",selectedFile)'
    )
    reacquired = (
        "let body;"
        "({body}={body:new FormData()});"
        "body=customContainer;"
        "({body}={body:new FormData()});"
        'body.append("attachment",selectedFile)'
    )

    assert "file_upload" in _types(positive)
    assert _types(killed) == []
    assert "file_upload" in _types(reacquired)


@pytest.mark.parametrize(
    "source",
    [
        (
            "const state={body:new FormData()};"
            'state.body.append("attachment",selectedFile)'
        ),
        (
            "const state={body:new FormData()};"
            "const body=state.body;"
            'body.append("attachment",selectedFile)'
        ),
        (
            "const values=[new FormData()];"
            'values[0].append("attachment",selectedFile)'
        ),
    ],
)
def test_formdata_object_and_array_member_allocations_are_detected(
    source: str,
) -> None:
    assert "file_upload" in _types(source)


def test_formdata_member_kill_and_reacquisition_are_temporal() -> None:
    killed = (
        "const state={body:new FormData()};"
        "state.body=customContainer;"
        'state.body.append("attachment",selectedFile)'
    )
    reacquired = (
        "const state={body:new FormData()};"
        "state.body=customContainer;"
        "state.body=new FormData();"
        'state.body.append("attachment",selectedFile)'
    )

    assert _types(killed) == []
    assert "file_upload" in _types(reacquired)


def test_formdata_root_and_member_replacements_share_one_temporal_order() -> None:
    root_kills_older_member = (
        "let state={body:new FormData()};"
        "state.body=new FormData();"
        "state=customContainer;"
        'state.body.append("attachment",selectedFile)'
    )
    root_reacquires_after_member_kill = (
        "let state={body:new FormData()};"
        "state.body=customContainer;"
        "state={body:new FormData()};"
        'state.body.append("attachment",selectedFile)'
    )

    assert _types(root_kills_older_member) == []
    assert "file_upload" in _types(root_reacquires_after_member_kill)


def test_formdata_ancestor_member_replacement_controls_nested_receiver() -> None:
    killed = (
        "const state={body:{upload:new FormData()}};"
        "state.body=customContainer;"
        'state.body.upload.append("attachment",selectedFile)'
    )
    reacquired = (
        "const state={body:{upload:new FormData()}};"
        "state.body=customContainer;"
        "state.body={upload:new FormData()};"
        'state.body.upload.append("attachment",selectedFile)'
    )

    assert _types(killed) == []
    assert "file_upload" in _types(reacquired)


@pytest.mark.parametrize(
    "constructor",
    [
        "window.FormData",
        "globalThis.FormData",
        "self.FormData",
    ],
)
def test_exact_global_formdata_member_constructors_are_detected(
    constructor: str,
) -> None:
    assert "file_upload" in _types(
        f"const body=new {constructor}();"
        'body.append("attachment",selectedFile)'
    )


@pytest.mark.parametrize(
    "assignment_target",
    [
        "FormData",
        "window.FormData",
        "globalThis.FormData",
        "self.FormData",
    ],
)
@pytest.mark.parametrize(
    "constructor",
    [
        "FormData",
        "window.FormData",
        "globalThis.FormData",
        "self.FormData",
    ],
)
def test_global_formdata_constructor_kill_is_shared_across_exact_hosts(
    assignment_target: str,
    constructor: str,
) -> None:
    assert _types(
        f"{assignment_target}=CustomContainer;"
        f"const body=new {constructor}();"
        'body.append("attachment",selectedFile)'
    ) == []


@pytest.mark.parametrize(
    "assignment_target",
    [
        "FormData",
        "window.FormData",
        "globalThis.FormData",
        "self.FormData",
    ],
)
@pytest.mark.parametrize(
    "constructor",
    [
        "FormData",
        "window.FormData",
        "globalThis.FormData",
        "self.FormData",
    ],
)
def test_saved_native_formdata_restores_the_shared_global_slot(
    assignment_target: str,
    constructor: str,
) -> None:
    assert "file_upload" in _types(
        "const NativeFormData=FormData;"
        f"{assignment_target}=CustomContainer;"
        f"{assignment_target}=NativeFormData;"
        f"const body=new {constructor}();"
        'body.append("attachment",selectedFile)'
    )


def test_formdata_capture_after_kill_and_killed_global_alias_do_not_restore() -> None:
    captured_after_kill = (
        "window.FormData=CustomContainer;"
        "const NativeFormData=globalThis.FormData;"
        "self.FormData=NativeFormData;"
        "const body=new FormData();"
        'body.append("attachment",selectedFile)'
    )
    killed_global_alias = (
        "FormData=CustomContainer;"
        "window.FormData=globalThis.FormData;"
        "const body=new self.FormData();"
        'body.append("attachment",selectedFile)'
    )

    assert _types(captured_after_kill) == []
    assert _types(killed_global_alias) == []


def test_formdata_allocation_before_global_kill_remains_native() -> None:
    assert "file_upload" in _types(
        "const body=new window.FormData();"
        "globalThis.FormData=CustomContainer;"
        'body.append("attachment",selectedFile)'
    )


@pytest.mark.parametrize("operator", ["||=", "??="])
def test_truthy_native_formdata_logical_assignment_preserves_constructor(
    operator: str,
) -> None:
    assert "file_upload" in _types(
        f"window.FormData {operator} CustomContainer;"
        "const body=new self.FormData();"
        'body.append("attachment",selectedFile)'
    )


def test_truthy_native_formdata_and_assignment_replaces_constructor() -> None:
    assert _types(
        "globalThis.FormData &&= CustomContainer;"
        "const body=new FormData();"
        'body.append("attachment",selectedFile)'
    ) == []


@pytest.mark.parametrize(
    ("initial", "operator", "expected"),
    [
        ("null", "||=", True),
        ("null", "??=", True),
        ("false", "&&=", False),
        ("CustomContainer", "||=", False),
        ("CustomContainer", "??=", False),
    ],
)
def test_formdata_logical_assignment_uses_exact_truth_and_nullish_state(
    initial: str,
    operator: str,
    expected: bool,
) -> None:
    source = (
        "const NativeFormData=FormData;"
        f"self.FormData={initial};"
        f"window.FormData {operator} NativeFormData;"
        "const body=new globalThis.FormData();"
        'body.append("attachment",selectedFile)'
    )

    assert ("file_upload" in _types(source)) is expected


@pytest.mark.parametrize(
    ("declaration", "operator", "expected"),
    [
        ("function CustomContainer(){}", "&&=", True),
        ("const current={}", "&&=", True),
        ("const current=null", "||=", True),
        ("const current=0", "??=", False),
        ("const current={}", "||=", False),
    ],
)
def test_formdata_logical_assignment_resolves_exact_local_value_state(
    declaration: str,
    operator: str,
    expected: bool,
) -> None:
    assigned_name = (
        "CustomContainer"
        if declaration.startswith("function")
        else "current"
    )
    source = (
        "const NativeFormData=FormData;"
        f"{declaration};"
        f"FormData={assigned_name};"
        f"window.FormData {operator} NativeFormData;"
        "const body=new FormData();"
        'body.append("attachment",selectedFile)'
    )

    assert ("file_upload" in _types(source)) is expected


@pytest.mark.parametrize(
    "target",
    ["FormData", "window.FormData", "globalThis.FormData", "self.FormData"],
)
@pytest.mark.parametrize("pattern_kind", ["object", "array"])
def test_global_formdata_destructuring_assignment_kills_shared_slot(
    target: str,
    pattern_kind: str,
) -> None:
    assignment = (
        f"({{FormData:{target}}}={{FormData:CustomContainer}});"
        if pattern_kind == "object"
        else f"[{target}]=[CustomContainer];"
    )
    source = (
        assignment
        + "const body=new FormData();"
        + 'body.append("attachment",selectedFile)'
    )

    assert _types(source) == []


@pytest.mark.parametrize(
    "target",
    ["FormData", "window.FormData", "globalThis.FormData", "self.FormData"],
)
@pytest.mark.parametrize("pattern_kind", ["object", "array"])
def test_global_formdata_destructuring_assignment_restores_saved_native(
    target: str,
    pattern_kind: str,
) -> None:
    assignment = (
        f"({{FormData:{target}}}={{FormData:NativeFormData}});"
        if pattern_kind == "object"
        else f"[{target}]=[NativeFormData];"
    )
    source = (
        "const NativeFormData=FormData;"
        "FormData=CustomContainer;"
        + assignment
        + "const body=new self.FormData();"
        + 'body.append("attachment",selectedFile)'
    )

    assert "file_upload" in _types(source)


@pytest.mark.parametrize(
    "target",
    ["FormData", "window.FormData", "globalThis.FormData", "self.FormData"],
)
def test_global_formdata_destructuring_default_restores_only_when_undefined(
    target: str,
) -> None:
    restored = (
        "const NativeFormData=FormData;"
        "FormData=CustomContainer;"
        f"({{FormData:{target}=NativeFormData}}={{}});"
        "const body=new FormData();"
        'body.append("attachment",selectedFile)'
    )
    not_restored = (
        "const NativeFormData=FormData;"
        "FormData=CustomContainer;"
        f"({{FormData:{target}=NativeFormData}}="
        "{FormData:CustomContainer});"
        "const body=new FormData();"
        'body.append("attachment",selectedFile)'
    )

    assert "file_upload" in _types(restored)
    assert _types(not_restored) == []


@pytest.mark.parametrize(
    ("source_value", "expected"),
    [
        ("{}", True),
        ("{FormData:undefined}", True),
        ("{FormData:null}", False),
        ("getConfig()", False),
    ],
)
def test_global_formdata_destructuring_default_requires_exact_undefined(
    source_value: str,
    expected: bool,
) -> None:
    source = (
        "const NativeFormData=FormData;"
        "FormData=CustomContainer;"
        "let candidate;"
        f"({{FormData:self.FormData=NativeFormData}}={source_value});"
        "const body=new FormData();"
        'body.append("attachment",selectedFile)'
    )

    assert ("file_upload" in _types(source)) is expected


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        (
            "const NativeFormData=FormData;"
            "if(flag){FormData=CustomContainer}"
            "else{FormData=NativeFormData}"
            "const body=new FormData();"
            'body.append("attachment",selectedFile)',
            False,
        ),
        (
            "function upload(flag){"
            "if(flag){FormData=CustomContainer;return}"
            "const body=new FormData();"
            'body.append("attachment",selectedFile)'
            "}",
            True,
        ),
        (
            "function kill(){FormData=CustomContainer}"
            "kill();"
            "const body=new FormData();"
            'body.append("attachment",selectedFile)',
            False,
        ),
        (
            "const NativeFormData=FormData;"
            "FormData=CustomContainer;"
            "function restore(){FormData=NativeFormData}"
            "restore();"
            "const body=new FormData();"
            'body.append("attachment",selectedFile)',
            True,
        ),
        (
            "function outer(){inner()}"
            "function inner(){self.FormData=CustomContainer}"
            "outer();"
            "const body=new FormData();"
            'body.append("attachment",selectedFile)',
            False,
        ),
        (
            "function upload(){"
            "const body=new FormData();"
            'body.append("attachment",selectedFile)'
            "}"
            "FormData=CustomContainer;",
            False,
        ),
        (
            "const NativeFormData=FormData;"
            "FormData=CustomContainer;"
            "function upload(){"
            "const body=new FormData();"
            'body.append("attachment",selectedFile)'
            "}"
            "FormData=NativeFormData;",
            True,
        ),
    ],
)
def test_formdata_global_execution_state_follows_control_and_call_order(
    source: str,
    expected: bool,
) -> None:
    assert ("file_upload" in _types(source)) is expected


@pytest.mark.parametrize(
    ("control", "expected"),
    [
        (
            "flag"
            "?(FormData=NativeFormData)"
            ":(FormData=CustomContainer);",
            False,
        ),
        (
            "flag"
            "?(FormData=CustomContainer)"
            ":(FormData=NativeFormData);",
            False,
        ),
        (
            "flag"
            "?(FormData=NativeFormData)"
            ":(FormData=NativeFormData);",
            True,
        ),
        (
            "true"
            "?(FormData=NativeFormData)"
            ":(FormData=CustomContainer);",
            True,
        ),
        ("flag&&(FormData=NativeFormData);", False),
        ("true&&(FormData=NativeFormData);", True),
        (
            "FormData=NativeFormData;"
            "false&&(FormData=CustomContainer);",
            True,
        ),
        (
            "switch(flag){"
            "case 0:FormData=NativeFormData;break;"
            "default:FormData=CustomContainer"
            "}",
            False,
        ),
        (
            "switch(flag){"
            "case 0:FormData=CustomContainer;break;"
            "default:FormData=NativeFormData"
            "}",
            False,
        ),
        (
            "switch(flag){"
            "case 0:FormData=NativeFormData;break;"
            "default:FormData=NativeFormData"
            "}",
            True,
        ),
        (
            "try{FormData=NativeFormData}"
            "catch(error){FormData=CustomContainer}",
            False,
        ),
        (
            "try{FormData=CustomContainer}"
            "catch(error){FormData=NativeFormData}",
            False,
        ),
        (
            "try{FormData=CustomContainer}"
            "catch(error){}"
            "finally{FormData=NativeFormData}",
            True,
        ),
        ("while(flag){FormData=NativeFormData}", False),
        ("do{FormData=NativeFormData}while(false);", True),
    ],
)
def test_formdata_global_control_flow_joins_only_reachable_unanimous_state(
    control: str,
    expected: bool,
) -> None:
    source = (
        "const NativeFormData=FormData;"
        "FormData=CustomContainer;"
        f"{control}"
        "const body=new FormData();"
        'body.append("attachment",selectedFile)'
    )

    assert ("file_upload" in _types(source)) is expected


@pytest.mark.parametrize(
    ("callee_body", "expected"),
    [
        (
            "if(flag){FormData=NativeFormData}"
            "else{FormData=NativeFormData}",
            True,
        ),
        (
            "if(flag){FormData=NativeFormData}"
            "else{FormData=CustomContainer}",
            False,
        ),
    ],
)
def test_formdata_direct_callee_effect_uses_joined_control_state(
    callee_body: str,
    expected: bool,
) -> None:
    source = (
        "const NativeFormData=FormData;"
        "FormData=CustomContainer;"
        f"function update(flag){{{callee_body}}}"
        "update(runtimeFlag);"
        "const body=new FormData();"
        'body.append("attachment",selectedFile)'
    )

    assert ("file_upload" in _types(source)) is expected


@pytest.mark.parametrize(
    "declarations",
    [
        "let current;",
        "const alias=undefined;const current=alias;",
    ],
)
@pytest.mark.parametrize("operator", ["||=", "??="])
def test_formdata_logical_restore_resolves_undefined_local_aliases(
    declarations: str,
    operator: str,
) -> None:
    source = (
        "const NativeFormData=FormData;"
        + declarations
        + "FormData=current;"
        + f"FormData {operator} NativeFormData;"
        + "const body=new FormData();"
        + 'body.append("attachment",selectedFile)'
    )

    assert "file_upload" in _types(source)


@pytest.mark.parametrize(
    "assignment",
    [
        '({["FormData"]:FormData}={FormData:CustomContainer});',
        "({...FormData}={x:1});",
    ],
)
def test_computed_and_rest_destructuring_kill_global_formdata(
    assignment: str,
) -> None:
    source = (
        assignment
        + "const body=new FormData();"
        + 'body.append("attachment",selectedFile)'
    )

    assert _types(source) == []


@pytest.mark.parametrize(
    "restore",
    [
        "const source={FormData:NativeFormData};({FormData}=source);",
        "const source=[NativeFormData];[FormData]=source;",
    ],
)
def test_local_container_destructuring_restores_saved_native_formdata(
    restore: str,
) -> None:
    source = (
        "const NativeFormData=FormData;"
        "FormData=CustomContainer;"
        + restore
        + "const body=new FormData();"
        + 'body.append("attachment",selectedFile)'
    )

    assert "file_upload" in _types(source)


def test_destructured_saved_native_formdata_alias_remains_constructible() -> None:
    source = (
        "const {FormData:NativeFormData}={FormData};"
        "FormData=CustomContainer;"
        "const body=new NativeFormData();"
        'body.append("attachment",selectedFile)'
    )

    assert "file_upload" in _types(source)


@pytest.mark.parametrize(
    "source",
    [
        (
            "function build(window){"
            "const body=new window.FormData();"
            'body.append("attachment",selectedFile)'
            "}"
        ),
        (
            "const runtime={FormData:CustomContainer};"
            "const body=new runtime.FormData();"
            'body.append("attachment",selectedFile)'
        ),
    ],
)
def test_formdata_member_constructor_rejects_shadowed_or_custom_hosts(
    source: str,
) -> None:
    assert _types(source) == []


def test_formdata_constructor_alias_kill_and_reacquisition_are_temporal() -> None:
    positive = (
        "const FD=FormData;"
        "const body=new FD();"
        'body.append("attachment",selectedFile)'
    )
    killed = (
        "let FD=FormData;"
        "FD=CustomContainer;"
        "const body=new FD();"
        'body.append("attachment",selectedFile)'
    )
    reacquired = (
        "let FD=FormData;"
        "FD=CustomContainer;"
        "FD=FormData;"
        "const body=new FD();"
        'body.append("attachment",selectedFile)'
    )

    assert "file_upload" in _types(positive)
    assert _types(killed) == []
    assert "file_upload" in _types(reacquired)


@pytest.mark.parametrize(
    "helper",
    [
        "function make(){return new FormData()}",
        "const make=()=>new FormData();",
    ],
)
def test_exact_helper_returned_formdata_is_detected(helper: str) -> None:
    assert "file_upload" in _types(
        f"{helper}"
        "const body=make();"
        'body.append("attachment",selectedFile)'
    )


def test_custom_or_cyclic_formdata_helpers_do_not_overclaim() -> None:
    custom = (
        "function make(){return customContainer}"
        "const body=make();"
        'body.append("attachment",selectedFile)'
    )
    cyclic = (
        "function first(){return second()}"
        "function second(){return first()}"
        "const body=first();"
        'body.append("attachment",selectedFile)'
    )

    assert _types(custom) == []
    findings, context = _detect_with_context(cyclic)
    assert findings == []
    assert "analysis_incomplete" not in context.metadata


def test_formdata_member_alias_cycle_terminates_without_incompleteness() -> None:
    source = (
        "let first,second;"
        "first=second;"
        "second=first;"
        'first.body.append("attachment",selectedFile)'
    )

    findings, context = _detect_with_context(source)

    assert findings == []
    assert "analysis_incomplete" not in context.metadata


def test_formdata_helper_return_depth_cap_is_disclosed() -> None:
    helpers = ["function make0(){return new FormData()}"]
    helpers.extend(
        f"function make{index}(){{return make{index - 1}()}}"
        for index in range(1, 35)
    )
    source = (
        "".join(helpers)
        + "const body=make34();"
        + 'body.append("attachment",selectedFile)'
    )
    findings, context = _detect_with_context(source)

    assert findings == []
    events = context.metadata["analysis_incomplete"]
    assert any(
        event["reason"] == "formdata_expression_budget_exhausted"
        and event["expression_depth_limit"] == 32
        for event in events
    )


def test_formdata_constructor_effect_depth_cap_is_disclosed_and_conservative() -> None:
    functions = ["function invoke0(){FormData=CustomContainer;}"]
    functions.extend(
        f"function invoke{index}(){{invoke{index - 1}();}}"
        for index in range(1, 35)
    )
    source = (
        "".join(functions)
        + "invoke34();"
        + "const body=new FormData();"
        + 'body.append("attachment",selectedFile)'
    )
    findings, context = _detect_with_context(source)

    assert findings == []
    events = context.metadata["analysis_incomplete"]
    assert any(
        event["reason"] == "formdata_constructor_effect_budget_exhausted"
        and event["effect_depth_limit"] == 32
        for event in events
    )


def test_deep_clean_callee_chain_does_not_kill_formdata_or_report_effect_cap() -> None:
    functions = ["function invoke0(){}"]
    functions.extend(
        f"function invoke{index}(){{invoke{index - 1}();}}"
        for index in range(1, 35)
    )
    source = (
        "".join(reversed(functions))
        + "invoke34();"
        + "const body=new FormData();"
        + 'body.append("attachment",selectedFile)'
    )
    findings, context = _detect_with_context(source)

    assert [finding.value_type for finding in findings] == ["file_upload"]
    assert not any(
        event["reason"] == "formdata_constructor_effect_budget_exhausted"
        for event in context.metadata.get("analysis_incomplete", [])
    )


@pytest.mark.parametrize(
    "invocation",
    [
        "add(body)",
        "add.call(null,body)",
        "invoke(body)",
        "invoke.call(null,body)",
    ],
)
def test_exact_one_hop_formdata_pass_through_is_detected(
    invocation: str,
) -> None:
    alias = "const invoke=add;" if invocation.startswith("invoke") else ""
    source = (
        "const body=new FormData();"
        f"{alias}"
        "function add(value){"
        'value.append("attachment",selectedFile)'
        "}"
        f"{invocation}"
    )

    assert "file_upload" in _types(source)


@pytest.mark.parametrize(
    "source",
    [
        (
            "const body=new FormData();"
            "function add(value){"
            "value=customContainer;"
            'value.append("attachment",selectedFile)'
            "}"
            "add(body)"
        ),
        (
            "const body=new FormData();"
            "function add(value){"
            "{const value=customContainer;"
            'value.append("attachment",selectedFile)}'
            "}"
            "add(body)"
        ),
        (
            "const body=new FormData();"
            "const add=customAdd;"
            "function unused(value){"
            'value.append("attachment",selectedFile)'
            "}"
            "add(body)"
        ),
    ],
)
def test_formdata_pass_through_rejects_killed_shadowed_or_custom_receivers(
    source: str,
) -> None:
    assert _types(source) == []


@pytest.mark.parametrize(
    ("invocation", "call_before_kill", "expected"),
    [
        ("invoke()", True, True),
        ("invoke()", False, False),
        ("invoke.call(null)", True, True),
        ("invoke.call(null)", False, False),
    ],
)
def test_callable_aliases_preserve_exact_formdata_caller_cutoffs(
    invocation: str,
    call_before_kill: bool,
    expected: bool,
) -> None:
    ordered = (
        f"{invocation};body=customContainer;"
        if call_before_kill
        else f"body=customContainer;{invocation};"
    )
    source = (
        "let body=new FormData();"
        "const invoke=later;"
        f"{ordered}"
        "function later(){"
        'body.append("attachment",selectedFile)'
        "}"
    )

    assert ("file_upload" in _types(source)) is expected


@pytest.mark.parametrize(
    ("call_before_kill", "expected"),
    [
        (True, True),
        (False, False),
    ],
)
def test_nested_callable_aliases_propagate_formdata_cutoffs(
    call_before_kill: bool,
    expected: bool,
) -> None:
    ordered = (
        "invokeOuter();body=customContainer;"
        if call_before_kill
        else "body=customContainer;invokeOuter();"
    )
    source = (
        "let body=new FormData();"
        "const invokeOuter=outer;"
        f"{ordered}"
        "function outer(){const invokeInner=inner;invokeInner()}"
        "function inner(){"
        'body.append("attachment",selectedFile)'
        "}"
    )

    assert ("file_upload" in _types(source)) is expected


def test_sibling_callable_alias_mutation_does_not_kill_program_alias() -> None:
    source = (
        "let body=new FormData();"
        "let invoke=later;"
        "function mutate(){invoke=noop}"
        "invoke();"
        "body=customContainer;"
        "function noop(){}"
        "function later(){"
        'body.append("attachment",selectedFile)'
        "}"
    )

    assert "file_upload" in _types(source)


def test_killed_callable_alias_does_not_dispatch_stale_upload_closure() -> None:
    source = (
        "let body=new FormData();"
        "let invoke=later;"
        "invoke=noop;"
        "invoke();"
        "body=customContainer;"
        "function noop(){}"
        "function later(){"
        'body.append("attachment",selectedFile)'
        "}"
    )

    assert _types(source) == []


def test_callable_alias_cycle_terminates_without_incompleteness() -> None:
    source = (
        "let body=new FormData();"
        "let first,second;"
        "first=second;"
        "second=first;"
        "first();"
        "body=customContainer;"
        "function later(){"
        'body.append("attachment",selectedFile)'
        "}"
    )
    findings, context = _detect_with_context(source)

    assert findings == []
    assert "analysis_incomplete" not in context.metadata


def test_formdata_binding_alias_depth_cap_is_disclosed() -> None:
    aliases = ["const alias0=body;"]
    aliases.extend(
        f"const alias{index}=alias{index - 1};"
        for index in range(1, 35)
    )
    source = (
        "const body=new FormData();"
        f"{''.join(aliases)}"
        'alias34.append("attachment",selectedFile)'
    )
    findings, context = _detect_with_context(source)

    assert findings == []
    events = context.metadata["analysis_incomplete"]
    assert any(
        event["reason"] == "formdata_binding_alias_budget_exhausted"
        and event["alias_depth_limit"] == 32
        for event in events
    )


def test_formdata_callable_alias_depth_cap_is_disclosed() -> None:
    aliases = ["const invoke0=later;"]
    aliases.extend(
        f"const invoke{index}=invoke{index - 1};"
        for index in range(1, 35)
    )
    source = (
        "let body=new FormData();"
        f"{''.join(aliases)}"
        "invoke34();"
        "body=customContainer;"
        "function later(){"
        'body.append("attachment",selectedFile)'
        "}"
    )
    findings, context = _detect_with_context(source)

    assert findings == []
    events = context.metadata["analysis_incomplete"]
    assert any(
        event["reason"] == "direct_call_alias_budget_exhausted"
        and event["alias_depth_limit"] == 32
        for event in events
    )


def test_formdata_callable_context_cap_preserves_results_and_is_disclosed() -> None:
    calls = "".join("later();" for _ in range(129))
    source = (
        "let body=new FormData();"
        f"{calls}"
        "body=customContainer;"
        "function later(){"
        'body.append("attachment",selectedFile)'
        "}"
    )
    findings, context = _detect_with_context(source)

    assert "file_upload" in [
        finding.value_type for finding in findings
    ]
    events = context.metadata["analysis_incomplete"]
    assert any(
        event["reason"] == "direct_call_context_budget_exhausted"
        and event["per_function_context_limit"] == 128
        for event in events
    )


def test_formdata_pass_through_beyond_one_hop_is_disclosed() -> None:
    source = (
        "const body=new FormData();"
        "function relay(value){add(value)}"
        "function add(value){"
        'value.append("attachment",selectedFile)'
        "}"
        "relay(body)"
    )
    findings, context = _detect_with_context(source)

    assert findings == []
    events = context.metadata["analysis_incomplete"]
    assert any(
        event["reason"] == "formdata_parameter_hop_limit"
        and event["parameter_hop_limit"] == 1
        for event in events
    )


def test_formdata_provenance_handles_five_thousand_unrelated_bindings() -> None:
    noise = "".join(
        f"const unrelated{index}=custom{index};"
        for index in range(5_000)
    )
    source = (
        "const body=new FormData();"
        f"{noise}"
        'body.append("attachment",selectedFile)'
    )
    findings, context = _detect_with_context(source)

    assert "file_upload" in [
        finding.value_type for finding in findings
    ]
    assert "analysis_incomplete" not in context.metadata
