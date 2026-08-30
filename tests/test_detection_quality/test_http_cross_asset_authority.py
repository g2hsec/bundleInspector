"""Authenticated phase-one producer/consumer facts for split webpack assets."""

from __future__ import annotations

from collections import Counter
from pathlib import Path

import pytest

from bundleInspector.config import Config
from bundleInspector.core.http_cross_asset_authority import (
    HttpAuthorityIncompleteReason,
    HttpAuthorityStatus,
    HttpConsumerDisposition,
    HttpMethod,
    HttpRealmConflictReason,
    encode_http_asset_authority_envelope,
)
from bundleInspector.core.orchestrator import Orchestrator
from bundleInspector.core.progress import PipelineStage
from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.rules import semantic_evidence
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.engine import RuleEngine
from bundleInspector.storage.models import (
    Category,
    Finding,
    IntermediateRepresentation,
    JSAsset,
)

_FILE_HASH = "http-cross-asset-fixture-hash"
_AUTHORITY_BINDING_KEY = bytes(range(32))
_VALUES = tuple(
    f"public_route_{name}_7K9mQ2xV8NpR"
    for name in (
        "alpha",
        "bravo",
        "charlie",
        "delta",
        "echo",
        "foxtrot",
        "golf",
        "hotel",
        "india",
        "juliet",
        "kilo",
        "lima",
    )
)


def _producer_factory(
    *,
    registration: str = "r.d(e,{Rest:()=>Http});",
    normalizer_predicate: str = "x.length>0",
    prefix: str = "",
) -> str:
    padding_methods = "".join(f"d{index}(){{return this}}" for index in range(20))
    return (
        "function(m,e,r){"
        f"{prefix}{registration}"
        "class Http{"
        "constructor(url,query={},cookies={},headers={},method=null,mime=null,body=null,"
        "preserve=false,keepalive=false){"
        "this._url=url,this._query=query,this._cookies=cookies,this._headers=headers,"
        "this._method=method,this._mime=mime,this._body=body,this._preserve=preserve,"
        "this._keepalive=keepalive}"
        'method(v){if(this._method&&this._method!==v)throw new Error("method");'
        "return this._method=v,this}"
        'static get(...s){return Http.url(...s).method("GET")} '
        'static post(...s){return Http.url(...s).method("POST")} '
        'static put(...s){return Http.url(...s).method("PUT")} '
        "static url(...s){return new Http(Http.normalize(...s))}"
        f'static normalize(...s){{return [...s].filter(x=>{normalizer_predicate}).join("/")}}'
        f"{padding_methods}"
        "}"
        "Http||(Http=Fallback);"
        "}"
    )


def _producer_factory_with_adjunct(
    *,
    alias_key: str = "adjunctSlotSentinel",
    member1: str = "adjunctFirstSentinel",
    member2: str = "adjunctSecondSentinel",
    arrow1: str = "(value,...rest)=>externalAdjunct(value,rest)",
    arrow2: str = "value=>inner=>externalNested(value,inner)",
) -> str:
    factory = _producer_factory(prefix="var AdjunctAliasSentinel,AdjunctHolderSentinel;")
    sequence = (
        "AdjunctAliasSentinel=Http||(Http={}),"
        "(AdjunctHolderSentinel=AdjunctAliasSentinel."
        f"{alias_key}||(AdjunctAliasSentinel.{alias_key}={{}})).{member1}={arrow1},"
        f"AdjunctHolderSentinel.{member2}={arrow2};"
    )
    return factory.replace("Http||(Http=Fallback);", sequence)


_ACTUAL_NORMALIZER = (
    'static normalize(...s){const path=[].slice.call(s.filter(x=>x.length>0),0)'
    '.join("/");return Http.clean(path)}'
)
_ACTUAL_NORMALIZER_COMPANION = (
    r'static clean(value){return (value=(value=value.replace(/:\//g,"://"))'
    r'.replace(/([^:\s])\/+/g,"$1/")).replace(/\/(\?|#)/g,"$1")}'
)


def _producer_factory_with_actual_normalizer() -> str:
    factory = _producer_factory_with_adjunct().replace(
        'static normalize(...s){return [...s].filter(x=>x.length>0).join("/")}',
        _ACTUAL_NORMALIZER,
        1,
    )
    return factory.replace(
        "d0(){return this}",
        _ACTUAL_NORMALIZER_COMPANION,
        1,
    )


_ADJUNCT_DEFERRED_CALL = (
    "Http.adjunctSlotSentinel.adjunctSecondSentinel(fallback,item.issue)"
)


def _producer_factory_with_adjunct_deferred_call(
    *,
    consequent: str = _ADJUNCT_DEFERRED_CALL,
    function_kind: str = "function",
) -> str:
    factory = _producer_factory_with_adjunct()
    result = (
        "DeferredRowsSentinel.map(item=>({...item,result:item.issue?"
        f"{consequent}:fallback}}))"
    )
    deferred = (
        f"function(fallback){{return {result}}}"
        if function_kind == "function"
        else f"fallback=>{result}"
    )
    prefix = (
        "var DeferredTargetSentinel={},DeferredRowsSentinel=[];"
        "((seed)=>{"
        f"DeferredTargetSentinel.transform={deferred};"
        "const left=0;const right=0;return seed})(null||{});"
    )
    registration = "r.d(e,{Rest:()=>Http});"
    updated = factory.replace(registration, prefix + registration, 1)
    assert updated != factory
    return updated


def _producer_factory_with_foreign_static_wrapper(
    *,
    definition: str = "static get(...args){return Http.get(...args).d0()}",
) -> str:
    factory = _producer_factory_with_adjunct_deferred_call()
    marker = (
        "AdjunctHolderSentinel.adjunctSecondSentinel="
        "value=>inner=>externalNested(value,inner);"
    )
    updated = factory.replace(
        marker,
        marker + f"class ForeignWrapperSentinel{{{definition}}}",
        1,
    )
    assert updated != factory
    return updated


def _producer_factory_with_padding_foreign_static_wrapper(
    *,
    target_definition: str = (
        'static delete(...args){return Http.url(...args).method("DELETE")}'
    ),
    foreign_definition: str = (
        "static delete(...args){return Http.delete(...args).d19()}"
    ),
) -> str:
    factory = _producer_factory_with_adjunct_deferred_call().replace(
        "d18(){return this}",
        target_definition,
        1,
    )
    marker = (
        "AdjunctHolderSentinel.adjunctSecondSentinel="
        "value=>inner=>externalNested(value,inner);"
    )
    updated = factory.replace(
        marker,
        marker + f"class PaddingWrapperSentinel{{{foreign_definition}}}",
        1,
    )
    assert updated != factory
    return updated


def _producer_factory_with_internal_instance_dispatch(
    *,
    target_definition: str = _ACTUAL_NORMALIZER,
    original_normalizer_definition: str = (
        "retiredNormalizerSentinel(){return this}"
    ),
    owner_definition: str = (
        'dispatch(...args){if(""!==this.guard)'
        'throw new Error("unexpected guard "+this.guard);'
        "return this.normalize(Http.normalize(...args))}"
    ),
    dispatch_definition: str = (
        "normalize(value){return "
        "this.guard=Http.normalize(this.guard,value),this}"
    ),
    encoded_definition: str = (
        "encoded(value){return "
        "this.guard=Http.normalize("
        "this.guard,encodeURIComponent(value)),this}"
    ),
    encoded_slot: str = "d6(){return this}",
    encoded_counterpart_definition: str = "d7(){return this}",
    encoder_prefix: str = "",
    owner_slot: str = "d2(){return this}",
) -> str:
    factory = _producer_factory_with_adjunct_deferred_call()
    if encoder_prefix:
        updated = factory.replace("class Http{", encoder_prefix + "class Http{", 1)
        assert updated != factory
        factory = updated
    method_marker = 'method(v){if(this._method&&this._method!==v)throw new Error("method");'
    factory = factory.replace(
        method_marker,
        target_definition + method_marker,
        1,
    )
    canonical_normalizer = (
        'static normalize(...s){return [...s].filter(x=>x.length>0).join("/")}'
    )
    if original_normalizer_definition != canonical_normalizer:
        updated = factory.replace(
            canonical_normalizer,
            original_normalizer_definition,
            1,
        )
        assert updated != factory
        factory = updated
    replacements = (
        ("d0(){return this}", _ACTUAL_NORMALIZER_COMPANION),
        (owner_slot, owner_definition),
        ("d5(){return this}", dispatch_definition),
        (encoded_slot, encoded_definition),
        ("d7(){return this}", encoded_counterpart_definition),
        ("d19(){return this}", ""),
    )
    for old, new in replacements:
        if old == new:
            continue
        updated = factory.replace(old, new, 1)
        assert updated != factory
        factory = updated
    return factory


def _producer_source(
    *,
    root: str = "self",
    realm: str = "webpackChunkdemo",
    module: int = 701,
    export: str = "Rest",
    normalizer_predicate: str = "x.length>0",
    prefix: str = "",
) -> str:
    registration = f"r.d(e,{{{export}:()=>Http}});"
    factory = _producer_factory(
        registration=registration,
        normalizer_predicate=normalizer_predicate,
        prefix=prefix,
    )
    return f"({root}.{realm}={root}.{realm}||[]).push([[1],{{{module}:{factory}}}]);"


def _producer_with_runtime(runtime: str, *, payload_tail: str = "") -> str:
    factory = _producer_factory()
    return (
        "(self.webpackChunkdemo=self.webpackChunkdemo||[]).push("
        f"[[1],{{701:{factory}}},{runtime}{payload_tail}]);"
    )


def _source_with_factory(factory: str, *, module: int = 701) -> str:
    return (
        "(self.webpackChunkdemo=self.webpackChunkdemo||[]).push("
        f"[[1],{{{module}:{factory}}}]);"
    )


def _actual_runtime() -> str:
    chunks = ",".join(str(index) for index in range(1, 37))
    return (
        "(l)=>{var h=x=>l(l.s=x);"
        f"l.O(0,[{chunks}],()=>(h(101),h(102),h(103))),l.O()}}"
    )


def _consumer_body(*, alias_multi_read: bool = False) -> str:
    alias_tail = ";audit(a)" if alias_multi_read else ""
    return ";".join(
        (
            f'u.Rest.get(base,"{_VALUES[0]}").json(body)',
            f'u.Rest.post(base,"{_VALUES[1]}").multipartFormData(name,value)',
            f'u.Rest.put(base,"{_VALUES[2]}").queryParam(name,value)',
            f'u.Rest.get(base,"{_VALUES[3]}").json(body)',
            f'u.Rest.post(base,"{_VALUES[4]}").json(body)',
            f'u.Rest.put(base,"{_VALUES[5]}").multipartFormData(name,value)',
            f'u.Rest.get(base,"{_VALUES[6]}").queryParam(name,value)',
            f'var a=u.Rest.get(base,"{_VALUES[7]}");this._ajax.json(a,options){alias_tail}',
            f'var b=u.Rest.post(base,"{_VALUES[8]}");this._ajax.file(b)',
            f'var c=u.Rest.put(base,"{_VALUES[9]}");this._ajax.json(c)',
            f'u.Rest.get(base,"{_VALUES[10]}").cookie(name,value)',
            f'u.Rest.post(base,"{_VALUES[11]}").cookie(name,value)',
        )
    )


def _consumer_source(
    *,
    root: str = "self",
    realm: str = "webpackChunkdemo",
    imported_module: int = 701,
    export: str = "Rest",
    body: str | None = None,
    prefix: str = "",
) -> str:
    consumer_body = _consumer_body() if body is None else body
    if export != "Rest":
        consumer_body = consumer_body.replace("u.Rest.", f"u.{export}.")
    return (
        f"({root}.{realm}={root}.{realm}||[]).push([[2],{{702:function(m,e,r){{"
        f"{prefix}var u=r({imported_module});class Consumer{{"
        "constructor(){this._ajax=this._ajaxFactory({})}"
        f"run(){{{consumer_body}}}"
        "}new Consumer().run()"
        "}}]);"
    )


def _consumer_with_unrelated_factories(
    factory_bodies: tuple[str, ...],
    *,
    body: str,
) -> str:
    source = _consumer_source(body=body)
    marker = "{702:function"
    additions = "".join(
        f"{800 + index}:function(m,e,r){{{factory_body}}},"
        for index, factory_body in enumerate(factory_bodies)
    )
    updated = source.replace(marker, "{" + additions + "702:function", 1)
    assert updated != source
    return updated


def _analyzed_asset(
    source: str,
) -> tuple[list[Finding], IntermediateRepresentation, AnalysisContext]:
    parsed = parse_js(source)
    assert parsed.success and not parsed.partial and parsed.ast is not None
    ir = build_ir(parsed.ast, "http-cross-asset.js", _FILE_HASH)
    engine = RuleEngine(Config().rules)
    engine.register_defaults()
    engine._context_filter = None
    context = AnalysisContext(
        file_url="http-cross-asset.js",
        file_hash=_FILE_HASH,
        source_content=source,
    )
    return engine.analyze(ir, context), ir, context


def _authority(
    source: str,
    *,
    findings: list[Finding] | None = None,
    ir: IntermediateRepresentation | None = None,
    context: AnalysisContext | None = None,
    analysis_file_hash: str = _FILE_HASH,
):
    if ir is None or context is None or findings is None:
        scanned_findings, scanned_ir, scanned_context = _analyzed_asset(source)
        findings = scanned_findings if findings is None else findings
        ir = scanned_ir if ir is None else ir
        context = scanned_context if context is None else context
    return semantic_evidence.authenticated_http_cross_asset_authority(
        findings,
        ir=ir,
        source_content=source,
        analysis_file_hash=analysis_file_hash,
        analysis_metadata=context.metadata,
        analysis_context=context,
        authority_binding_key=_AUTHORITY_BINDING_KEY,
    )


def _authority_with_registry_descriptor(
    *,
    omitted: tuple[str, ...] = (),
    overrides: dict[str, object] | None = None,
):
    source = _producer_source()
    parsed = parse_js(source)
    assert parsed.success and not parsed.partial and parsed.ast is not None
    pending: list[object] = [parsed.ast]
    descriptors: list[dict[str, object]] = []
    while pending:
        node = pending.pop()
        if isinstance(node, dict):
            key = node.get("key")
            value = node.get("value")
            if (
                node.get("type") == "Property"
                and isinstance(key, dict)
                and key.get("value") == 701
                and isinstance(value, dict)
                and value.get("type") == "FunctionExpression"
            ):
                descriptors.append(node)
            pending.extend(node.values())
        elif isinstance(node, list):
            pending.extend(node)
    assert len(descriptors) == 1
    descriptor = descriptors[0]
    for field_name in omitted:
        descriptor.pop(field_name, None)
    descriptor.update(overrides or {})

    ir = build_ir(parsed.ast, "http-cross-asset.js", _FILE_HASH)
    engine = RuleEngine(Config().rules)
    engine.register_defaults()
    engine._context_filter = None
    context = AnalysisContext(
        file_url="http-cross-asset.js",
        file_hash=_FILE_HASH,
        source_content=source,
    )
    findings = engine.analyze(ir, context)
    return _authority(source, findings=findings, ir=ir, context=context)


def _assert_atomic_incomplete(envelope, reason: HttpAuthorityIncompleteReason) -> None:
    assert envelope.status is HttpAuthorityStatus.INCOMPLETE
    assert envelope.incomplete_reasons == (reason,)
    assert envelope.producer_facts == ()
    assert envelope.consumer_claims == ()
    assert envelope.module_observations == ()
    assert envelope.realm_conflicts == ()


def test_actual_split_chunk_shapes_materialize_one_producer_and_twelve_consumers() -> None:
    producer_source = _producer_source()
    consumer_source = _consumer_source()
    assert "\n" not in producer_source and "\n" not in consumer_source

    producer = _authority(producer_source)
    consumer = _authority(consumer_source)

    assert producer.status is HttpAuthorityStatus.COMPLETE
    assert len(producer.module_observations) == 1
    assert producer.realm_conflicts == ()
    assert len(producer.producer_facts) == 1
    assert producer.consumer_claims == ()
    fact = producer.producer_facts[0]
    assert fact.factory_span == producer.module_observations[0].factory_span
    assert fact.methods == (HttpMethod.GET, HttpMethod.POST, HttpMethod.PUT)
    assert fact.proof_spans

    assert consumer.status is HttpAuthorityStatus.COMPLETE
    assert len(consumer.module_observations) == 1
    assert consumer.realm_conflicts == ()
    assert consumer.producer_facts == ()
    assert len(consumer.consumer_claims) == 12
    assert {claim.key for claim in consumer.consumer_claims} == {fact.key}
    assert Counter(claim.disposition for claim in consumer.consumer_claims) == Counter(
        {
            HttpConsumerDisposition.DIRECT_REQUEST_MEMBER: 7,
            HttpConsumerDisposition.EXTERNAL_EXECUTOR_ARG0: 3,
            HttpConsumerDisposition.COOKIE_ESCAPE: 2,
        }
    )
    assert all(
        claim.occurrence.source_file_sha256 == consumer.source_file_sha256
        and claim.call_span.source_file_sha256 == consumer.source_file_sha256
        and claim.terminal_span.source_file_sha256 == consumer.source_file_sha256
        for claim in consumer.consumer_claims
    )


def test_canonical_multi_export_map_selects_only_the_wrapper_class() -> None:
    factory = _producer_factory(
        prefix="class OtherA{}class OtherB{}",
        registration=(
            'r.d(e,{"Alpha":()=>OtherA,Beta:()=>OtherB,Rest:()=>Http,'
            "Missing:()=>Missing,Value:()=>value});"
        ),
    )
    envelope = _authority(_source_with_factory(factory))

    assert envelope.status is HttpAuthorityStatus.COMPLETE
    assert envelope.realm_conflicts == ()
    assert len(envelope.producer_facts) == 1


def test_two_distinct_exported_wrappers_emit_canonically_ordered_facts() -> None:
    wrapper_body = _producer_factory(registration="")[len("function(m,e,r){") : -1]
    other_body = wrapper_body.replace("Http", "Other")
    factory = (
        "function(m,e,r){"
        "r.d(e,{Rest:()=>Http,OtherRest:()=>Other});"
        f"{wrapper_body}{other_body}"
        "}"
    )
    envelope = _authority(_source_with_factory(factory))

    assert envelope.status is HttpAuthorityStatus.COMPLETE
    assert envelope.realm_conflicts == ()
    assert len(envelope.producer_facts) == 2
    assert [fact.key.export_sha256 for fact in envelope.producer_facts] == sorted(
        fact.key.export_sha256 for fact in envelope.producer_facts
    )


@pytest.mark.parametrize(
    "registration",
    [
        'r.d(e,{Rest:()=>Http,"Rest":()=>Http});',
        "r.d(e,{Rest:()=>Http,...other});",
        'r.d(e,{["Rest"]:()=>Http});',
        "r.d(e,{Rest:(value)=>Http});",
        "r.d(e,{Rest:()=>Http,Alias:()=>Http});",
    ],
)
def test_malformed_or_aliased_export_maps_remain_atomic(registration: str) -> None:
    _assert_atomic_incomplete(
        _authority(_source_with_factory(_producer_factory(registration=registration))),
        HttpAuthorityIncompleteReason.CONFLICT,
    )


def test_top_level_sequence_self_write_allows_unrelated_siblings() -> None:
    factory = _producer_factory().replace(
        "Http||(Http=Fallback);",
        "audit(1),Http||(Http=Fallback),audit(2);",
    )
    envelope = _authority(_source_with_factory(factory))

    assert envelope.status is HttpAuthorityStatus.COMPLETE
    assert envelope.realm_conflicts == ()
    assert len(envelope.producer_facts) == 1


@pytest.mark.parametrize(
    "replacement",
    [
        "Http=Http||Fallback;",
        "audit(1),Http=Http||Fallback,audit(2);",
    ],
)
def test_identity_preserving_assignment_self_write_is_a_wrapper_proof(
    replacement: str,
) -> None:
    factory = _producer_factory().replace("Http||(Http=Fallback);", replacement)
    envelope = _authority(_source_with_factory(factory))

    assert envelope.status is HttpAuthorityStatus.COMPLETE
    assert envelope.realm_conflicts == ()
    assert len(envelope.producer_facts) == 1


def test_exact_post_class_adjunct_is_bounded_noninterfering_proof() -> None:
    source = _source_with_factory(_producer_factory_with_adjunct())
    envelope = _authority(source)

    assert envelope.status is HttpAuthorityStatus.COMPLETE
    assert envelope.realm_conflicts == ()
    assert len(envelope.producer_facts) == 1
    proof_text = tuple(
        source[span.source_start : span.source_end]
        for span in envelope.producer_facts[0].proof_spans
    )
    for marker in (
        "AdjunctAliasSentinel=Http",
        ".adjunctFirstSentinel=",
        "AdjunctHolderSentinel.adjunctSecondSentinel=",
    ):
        assert any(marker in text for text in proof_text)
    encoded = encode_http_asset_authority_envelope(envelope)
    for raw_text in (
        b"AdjunctAliasSentinel",
        b"AdjunctHolderSentinel",
        b"adjunctSlotSentinel",
        b"externalAdjunct",
    ):
        assert raw_text not in encoded


def test_adjunct_exact_deferred_member1_call_capture_is_noninterfering() -> None:
    factory = _producer_factory_with_adjunct(
        arrow2=(
            "value=>inner=>externalTarget.invoke(value.member,"
            "(0,AdjunctHolderSentinel.adjunctFirstSentinel)(inner))"
        )
    )
    envelope = _authority(_source_with_factory(factory))

    assert envelope.status is HttpAuthorityStatus.COMPLETE
    assert envelope.realm_conflicts == ()
    assert len(envelope.producer_facts) == 1


@pytest.mark.parametrize(
    "arrow2",
    [
        (
            "value=>inner=>externalTarget.invoke(value.member,"
            "(0,AdjunctHolderSentinel.adjunctSecondSentinel)(inner))"
        ),
        (
            "value=>inner=>externalTarget.invoke(value.member,"
            "(1,AdjunctHolderSentinel.adjunctFirstSentinel)(inner))"
        ),
        (
            'value=>inner=>externalTarget.invoke(value.member,(0,'
            'AdjunctHolderSentinel["adjunctFirstSentinel"])(inner))'
        ),
        (
            "value=>inner=>externalTarget.invoke(value.member,"
            "(0,AdjunctHolderSentinel.adjunctFirstSentinel)(1))"
        ),
        (
            "value=>inner=>externalTarget.invoke("
            "(0,AdjunctHolderSentinel.adjunctFirstSentinel)(inner),value.member)"
        ),
        (
            "value=>inner=>externalTarget.invoke(value.member,"
            "(0,AdjunctHolderSentinel.adjunctFirstSentinel)(inner,value))"
        ),
    ],
)
def test_adjunct_deferred_holder_capture_near_misses_are_atomic(arrow2: str) -> None:
    _assert_atomic_incomplete(
        _authority(
            _source_with_factory(_producer_factory_with_adjunct(arrow2=arrow2))
        ),
        HttpAuthorityIncompleteReason.CONFLICT,
    )


@pytest.mark.parametrize(
    "overrides",
    [
        {"member2": "adjunctFirstSentinel"},
        {"alias_key": "get"},
        {"member1": "then"},
        {"member2": "Rest"},
        {"alias_key": "password"},
    ],
)
def test_adjunct_duplicate_core_reserved_export_or_credential_keys_are_atomic(
    overrides: dict[str, str],
) -> None:
    _assert_atomic_incomplete(
        _authority(_source_with_factory(_producer_factory_with_adjunct(**overrides))),
        HttpAuthorityIncompleteReason.CONFLICT,
    )


@pytest.mark.parametrize(
    "key",
    [
        "hasOwnProperty",
        "toLocaleString",
        "isPrototypeOf",
        "propertyIsEnumerable",
        "__defineGetter__",
        "__defineSetter__",
        "__lookupGetter__",
        "__lookupSetter__",
    ],
)
def test_adjunct_inherited_object_prototype_keys_are_atomic(key: str) -> None:
    _assert_atomic_incomplete(
        _authority(
            _source_with_factory(_producer_factory_with_adjunct(member1=key))
        ),
        HttpAuthorityIncompleteReason.CONFLICT,
    )


@pytest.mark.parametrize(
    ("old", "new"),
    [
        (
            "AdjunctAliasSentinel.adjunctSlotSentinel={}",
            "AdjunctAliasSentinel.adjunctSlotSentinel={value:1}",
        ),
        (
            "AdjunctAliasSentinel.adjunctSlotSentinel||",
            'AdjunctAliasSentinel["adjunctSlotSentinel"]||',
        ),
        (
            "adjunctSlotSentinel||(AdjunctAliasSentinel",
            "adjunctSlotSentinel&&(AdjunctAliasSentinel",
        ),
        (
            "AdjunctAliasSentinel=Http||(Http={})",
            "AdjunctAliasSentinel+=Http||(Http={})",
        ),
    ],
)
def test_adjunct_fallback_computed_or_operator_near_misses_are_atomic(
    old: str,
    new: str,
) -> None:
    factory = _producer_factory_with_adjunct().replace(old, new, 1)

    _assert_atomic_incomplete(
        _authority(_source_with_factory(factory)),
        HttpAuthorityIncompleteReason.CONFLICT,
    )


def test_adjunct_order_change_is_atomic() -> None:
    member1 = (
        "(AdjunctHolderSentinel=AdjunctAliasSentinel.adjunctSlotSentinel||"
        "(AdjunctAliasSentinel.adjunctSlotSentinel={})).adjunctFirstSentinel="
        "(value,...rest)=>externalAdjunct(value,rest)"
    )
    member2 = (
        "AdjunctHolderSentinel.adjunctSecondSentinel="
        "value=>inner=>externalNested(value,inner)"
    )
    factory = _producer_factory_with_adjunct().replace(
        f"{member1},{member2};",
        f"{member2},{member1};",
        1,
    )

    _assert_atomic_incomplete(
        _authority(_source_with_factory(factory)),
        HttpAuthorityIncompleteReason.CONFLICT,
    )


def test_adjunct_extra_sequence_sibling_is_atomic() -> None:
    factory = _producer_factory_with_adjunct().replace(
        "value=>inner=>externalNested(value,inner);",
        "value=>inner=>externalNested(value,inner),audit(1);",
        1,
    )

    _assert_atomic_incomplete(
        _authority(_source_with_factory(factory)),
        HttpAuthorityIncompleteReason.CONFLICT,
    )


@pytest.mark.parametrize(
    "name",
    ["AdjunctAliasSentinel", "AdjunctHolderSentinel"],
)
def test_adjunct_alias_or_holder_extra_occurrence_is_atomic(name: str) -> None:
    factory = _producer_factory_with_adjunct().replace(
        "class Http{",
        f"audit({name});class Http{{",
        1,
    )

    _assert_atomic_incomplete(
        _authority(_source_with_factory(factory)),
        HttpAuthorityIncompleteReason.CONFLICT,
    )


@pytest.mark.parametrize(
    "arrow",
    [
        "()=>Http",
        "()=>AdjunctAliasSentinel",
        "()=>AdjunctHolderSentinel",
        "()=>this",
        "()=>arguments",
        '()=>eval("adjunct-eval")',
        "()=>new.target",
        "(value=1)=>value",
    ],
)
def test_adjunct_arrow_capture_or_dynamic_context_is_atomic(arrow: str) -> None:
    _assert_atomic_incomplete(
        _authority(
            _source_with_factory(_producer_factory_with_adjunct(arrow1=arrow))
        ),
        HttpAuthorityIncompleteReason.CONFLICT,
    )


def test_adjunct_key_does_not_become_a_declared_class_call_target() -> None:
    factory = _producer_factory_with_adjunct().replace(
        "d0(){return this}",
        "static d0(){return Http.adjunctFirstSentinel()}",
        1,
    )

    _assert_atomic_incomplete(
        _authority(_source_with_factory(factory)),
        HttpAuthorityIncompleteReason.CONFLICT,
    )


@pytest.mark.parametrize(
    "replacement",
    [
        "Http||(Http=Fallback),Http||(Http=Other);",
        "Alias=Http,Http||(Http=Fallback);",
        "Http.member=1,Http||(Http=Fallback);",
        "flag?(Http||(Http=Fallback)):0,audit(1);",
        "Http||(Http+=Fallback),audit(1);",
    ],
)
def test_class_related_sequence_siblings_remain_atomic(replacement: str) -> None:
    factory = _producer_factory().replace("Http||(Http=Fallback);", replacement)

    _assert_atomic_incomplete(
        _authority(_source_with_factory(factory)),
        HttpAuthorityIncompleteReason.CONFLICT,
    )


@pytest.mark.parametrize(
    "replacement",
    [
        "Http=Http||(Fallback||Http);",
        "Http,(Http=Fallback);",
        "audit(Http=Http||Fallback),audit(1);",
        "Http+=Http||Fallback;",
    ],
)
def test_assignment_self_write_near_misses_remain_atomic(replacement: str) -> None:
    factory = _producer_factory().replace("Http||(Http=Fallback);", replacement)

    _assert_atomic_incomplete(
        _authority(_source_with_factory(factory)),
        HttpAuthorityIncompleteReason.CONFLICT,
    )


def test_nested_different_binding_self_write_is_not_a_wrapper_proof() -> None:
    factory = _producer_factory().replace(
        "Http||(Http=Fallback);",
        "(()=>{let Http;return Http||(Http=Fallback)})(),audit(1);",
    )
    envelope = _authority(_source_with_factory(factory))

    assert envelope.status is HttpAuthorityStatus.COMPLETE
    assert envelope.producer_facts == ()


def test_nested_different_binding_assignment_is_not_a_wrapper_proof() -> None:
    factory = _producer_factory().replace(
        "Http||(Http=Fallback);",
        "(()=>{let Http;return Http=Http||Fallback})(),audit(1);",
    )
    envelope = _authority(_source_with_factory(factory))

    assert envelope.status is HttpAuthorityStatus.COMPLETE
    assert envelope.producer_facts == ()


def test_static_method_direct_declared_call_and_new_are_allowed_class_reads() -> None:
    factory = _producer_factory().replace(
        "d0(){return this}",
        'static d0(){Http.get();return new Http("nested")}',
        1,
    )
    envelope = _authority(_source_with_factory(factory))

    assert envelope.status is HttpAuthorityStatus.COMPLETE
    assert envelope.realm_conflicts == ()
    assert len(envelope.producer_facts) == 1


def test_exact_adjunct_member2_call_in_deferred_mapper_is_allowed_class_read() -> None:
    envelope = _authority(
        _source_with_factory(_producer_factory_with_adjunct_deferred_call())
    )

    assert envelope.status is HttpAuthorityStatus.COMPLETE
    assert envelope.realm_conflicts == ()
    assert len(envelope.producer_facts) == 1


@pytest.mark.parametrize(
    ("consequent", "function_kind"),
    [
        (
            "Http.adjunctSlotSentinel.adjunctFirstSentinel(fallback,item.issue)",
            "function",
        ),
        (
            "Http.adjunctSlotSentinel.extraSentinel."
            "adjunctSecondSentinel(fallback,item.issue)",
            "function",
        ),
        (
            'Http.adjunctSlotSentinel["adjunctSecondSentinel"]'
            "(fallback,item.issue)",
            "function",
        ),
        (
            "Http.adjunctSlotSentinel?.adjunctSecondSentinel"
            "(fallback,item.issue)",
            "function",
        ),
        ("Http.adjunctSlotSentinel.adjunctSecondSentinel", "function"),
        (
            "sink(Http.adjunctSlotSentinel.adjunctSecondSentinel)",
            "function",
        ),
        ("(Http.adjunctSlotSentinel.adjunctSecondSentinel=evil)", "function"),
        (_ADJUNCT_DEFERRED_CALL, "arrow"),
    ],
)
def test_adjunct_deferred_class_read_near_misses_remain_atomic(
    consequent: str,
    function_kind: str,
) -> None:
    factory = _producer_factory_with_adjunct_deferred_call(
        consequent=consequent,
        function_kind=function_kind,
    )

    _assert_atomic_incomplete(
        _authority(_source_with_factory(factory)),
        HttpAuthorityIncompleteReason.CONFLICT,
    )


def test_foreign_static_wrapper_may_delegate_one_http_verb_class_read() -> None:
    envelope = _authority(
        _source_with_factory(_producer_factory_with_foreign_static_wrapper())
    )

    assert envelope.status is HttpAuthorityStatus.COMPLETE
    assert envelope.realm_conflicts == ()
    assert len(envelope.producer_facts) == 1


@pytest.mark.parametrize(
    "definition",
    [
        "get(...args){return Http.get(...args).d0()}",
        "static post(...args){return Http.get(...args).d0()}",
        'static get(...args){return Http["get"](...args).d0()}',
        "static get(...args){return Http?.get(...args).d0()}",
        "static get(...args){return Http.get(args).d0()}",
        "static get(...args){return Http.get(...args).method()}",
        "static get(...args){return Http.get(...args).d0(args)}",
        "static get(...args){audit(Http);return Http.get(...args).d0()}",
        "static get(...args){Http.get=evil;return Http.get(...args).d0()}",
    ],
)
def test_foreign_static_wrapper_near_misses_remain_atomic(definition: str) -> None:
    factory = _producer_factory_with_foreign_static_wrapper(definition=definition)

    _assert_atomic_incomplete(
        _authority(_source_with_factory(factory)),
        HttpAuthorityIncompleteReason.CONFLICT,
    )


def test_exact_padding_static_foreign_wrapper_is_allowed_class_read() -> None:
    envelope = _authority(
        _source_with_factory(
            _producer_factory_with_padding_foreign_static_wrapper()
        )
    )

    assert envelope.status is HttpAuthorityStatus.COMPLETE
    assert envelope.realm_conflicts == ()
    assert len(envelope.producer_facts) == 1


@pytest.mark.parametrize(
    ("target_definition", "foreign_definition"),
    [
        (
            'static delete(...args){return Http.url(...args).method("DELETE")}',
            "static patch(...args){return Http.delete(...args).d19()}",
        ),
        (
            'static delete(...args){return Http.url(...args).method("DELETE")}',
            "delete(...args){return Http.delete(...args).d19()}",
        ),
        (
            'static delete(...args){return Http.url(...args).method("DELETE")}',
            "static delete(...args){return Http.delete(...args).extra.d19()}",
        ),
        (
            'static delete(...args){return Http.url(...args).method("DELETE")}',
            "static delete(...args){return Http.delete(args).d19()}",
        ),
        (
            'static delete(...args){return Http.url(...args).method("DELETE")}',
            'static delete(...args){return Http["delete"](...args).d19()}',
        ),
        (
            'static delete(...args){return Http.url(...args).method("DELETE")}',
            "static delete(...args){return Http?.delete(...args).d19()}",
        ),
        (
            'static delete(...args){return Http.url(...args).method("DELETE")}',
            "static delete(...args){return Http.delete}",
        ),
        (
            'static delete(...args){return Http.url(...args).method("DELETE")}',
            "static delete(...args){audit(Http);return Http.delete(...args).d19()}",
        ),
        (
            'static delete(...args){return Http.url(...args).method("DELETE")}',
            "static delete(...args){Http.delete=evil;return Http.delete(...args).d19()}",
        ),
        (
            'static delete(...args){return Http.unknown(...args).method("DELETE")}',
            "static delete(...args){return Http.delete(...args).d19()}",
        ),
        (
            'static delete(...args){return Http.url(args).method("DELETE")}',
            "static delete(...args){return Http.delete(...args).d19()}",
        ),
        (
            'static delete(...args){return Http["url"](...args).method("DELETE")}',
            "static delete(...args){return Http.delete(...args).d19()}",
        ),
        (
            'static delete(...args){return Http?.url(...args).method("DELETE")}',
            "static delete(...args){return Http.delete(...args).d19()}",
        ),
        (
            'static delete(...args){return Http.url(...args).method("GET")}',
            "static delete(...args){return Http.delete(...args).d19()}",
        ),
        (
            'static delete(...args){return Http.url(...args).method("DELETE")}',
            "static delete(...args){return Http.delete(...args).d0()}",
        ),
    ],
)
def test_padding_static_foreign_wrapper_near_misses_remain_atomic(
    target_definition: str,
    foreign_definition: str,
) -> None:
    factory = _producer_factory_with_padding_foreign_static_wrapper(
        target_definition=target_definition,
        foreign_definition=foreign_definition,
    )

    _assert_atomic_incomplete(
        _authority(_source_with_factory(factory)),
        HttpAuthorityIncompleteReason.CONFLICT,
    )


def test_exact_same_class_internal_instance_dispatch_is_allowed_class_read() -> None:
    envelope = _authority(
        _source_with_factory(_producer_factory_with_internal_instance_dispatch())
    )

    assert envelope.status is HttpAuthorityStatus.COMPLETE
    assert envelope.realm_conflicts == ()
    assert len(envelope.producer_facts) == 1


def test_exact_encoded_self_normalization_is_allowed_class_read() -> None:
    envelope = _authority(
        _source_with_factory(_producer_factory_with_internal_instance_dispatch())
    )

    assert envelope.status is HttpAuthorityStatus.COMPLETE
    assert envelope.realm_conflicts == ()
    assert len(envelope.producer_facts) == 1


@pytest.mark.parametrize(
    "overrides",
    [
        {"encoded_slot": "d8(){return this}"},
        {
            "encoded_counterpart_definition": (
                "static encoded(){return this}"
            )
        },
        {
            "encoded_definition": (
                "normalize(value){return "
                "this.guard=Http.normalize("
                "this.guard,encodeURIComponent(value)),this}"
            )
        },
        {
            "encoded_definition": (
                "encoded(value){return "
                "this.other=Http.normalize("
                "this.other,encodeURIComponent(value)),this}"
            )
        },
        {"encoder_prefix": "var encodeURIComponent=value=>value;"},
        {"encoder_prefix": "encodeURIComponent=evil;"},
        {
            "encoded_definition": (
                "encoded(value){return "
                "this.guard=Http.normalize("
                "this.guard,decodeURIComponent(value)),this}"
            )
        },
        {
            "encoded_definition": (
                "encoded(value){return "
                "this.guard=Http.normalize("
                "this.guard,encodeURIComponent()),this}"
            )
        },
        {
            "encoded_definition": (
                "encoded(value){return "
                "this.guard=Http.normalize("
                "this.guard,encodeURIComponent(value,value)),this}"
            )
        },
        {
            "encoded_definition": (
                "encoded(value){return "
                "this.guard=Http.normalize("
                "this.guard,encodeURIComponent?.(value)),this}"
            )
        },
        {
            "encoded_definition": (
                "encoded(value){return "
                'this.guard=Http["normalize"]('
                "this.guard,encodeURIComponent(value)),this}"
            )
        },
        {
            "encoded_definition": (
                "encoded(value){return "
                "this.guard=Http?.normalize("
                "this.guard,encodeURIComponent(value)),this}"
            )
        },
        {
            "encoded_definition": (
                "encoded(value){return "
                'this["guard"]=Http.normalize('
                "this.guard,encodeURIComponent(value)),this}"
            )
        },
        {
            "encoded_definition": (
                "encoded(value){return "
                "this.guard=Http.normalize("
                'this["guard"],encodeURIComponent(value)),this}'
            )
        },
        {
            "encoded_definition": (
                "encoded(value){return "
                "this.guard+=Http.normalize("
                "this.guard,encodeURIComponent(value)),this}"
            )
        },
        {
            "encoded_definition": (
                "encoded(value){return this,"
                "this.guard=Http.normalize("
                "this.guard,encodeURIComponent(value))}"
            )
        },
        {
            "encoded_definition": (
                "encoded(value){return "
                "this.guard=Http.normalize("
                "this.guard,encodeURIComponent(value)),value}"
            )
        },
        {
            "encoded_definition": (
                "encoded(value){return "
                "this.guard=Http.normalize("
                "this.guard,encodeURIComponent(value)),audit(value),this}"
            )
        },
        {
            "encoded_definition": (
                "encoded(value){return "
                "this.guard=Http.normalize("
                "this.guard,encodeURIComponent(value)+Http),this}"
            )
        },
        {
            "encoded_definition": (
                "encoded(value){return "
                "this.guard=(Http.normalize=evil)("
                "this.guard,encodeURIComponent(value)),this}"
            )
        },
        {
            "encoded_definition": (
                "encoded(value){return "
                "this.guard=Http.normalize("
                "encodeURIComponent(value)),this}"
            )
        },
        {
            "encoded_definition": (
                "encoded(value){return "
                "this.guard=Http.normalize("
                "this.guard,extra,encodeURIComponent(value)),this}"
            )
        },
        {
            "encoded_definition": (
                "get encoded(){return "
                "Http.normalize("
                "this.guard,encodeURIComponent(value))}"
            )
        },
        {
            "encoded_definition": (
                "encoded(...value){return "
                "this.guard=Http.normalize("
                "this.guard,encodeURIComponent(value)),this}"
            )
        },
    ],
)
def test_encoded_self_normalization_near_misses_remain_atomic(
    overrides: dict[str, str],
) -> None:
    factory = _producer_factory_with_internal_instance_dispatch(**overrides)

    _assert_atomic_incomplete(
        _authority(_source_with_factory(factory)),
        HttpAuthorityIncompleteReason.CONFLICT,
    )


@pytest.mark.parametrize(
    "overrides",
    [
        {"owner_slot": "d3(){return this}"},
        {
            "owner_definition": (
                'dispatch(...args){if(this.guard===null)'
                'throw new Error("unexpected guard "+this.guard);'
                "return this.normalize(Http.normalize(...args))}"
            )
        },
        {
            "owner_definition": (
                'dispatch(...args){if(""===this.guard)'
                'throw new Error("unexpected guard "+this.guard);'
                "return this.normalize(Http.normalize(...args))}"
            )
        },
        {
            "owner_definition": (
                'dispatch(...args){if(0!==this.guard)'
                'throw new Error("unexpected guard "+this.guard);'
                "return this.normalize(Http.normalize(...args))}"
            )
        },
        {
            "owner_definition": (
                'dispatch(...args){if("expected"!==this.other)'
                'throw new Error("unexpected guard "+this.other);'
                "return this.normalize(Http.normalize(...args))}"
            )
        },
        {
            "owner_definition": (
                'dispatch(...args){if("expected"!==this.guard)'
                'throw new Error("unexpected guard");'
                "return this.normalize(Http.normalize(...args))}"
            )
        },
        {
            "owner_definition": (
                'dispatch(...args){if("expected"!==this.guard)'
                'throw new Error("unexpected guard "+this.other);'
                "return this.normalize(Http.normalize(...args))}"
            )
        },
        {
            "owner_definition": (
                'dispatch(...args){if("expected"!==this.guard)'
                'throw new LocalError("unexpected guard "+this.guard);'
                "return this.normalize(Http.normalize(...args))}"
            )
        },
        {
            "owner_definition": (
                'dispatch(...args){if("expected"!==this.guard)'
                'throw new Error("unexpected guard "+this.guard);'
                "return this.other(Http.normalize(...args))}"
            )
        },
        {
            "owner_definition": (
                'dispatch(...args){if("expected"!==this.guard)'
                'throw new Error("unexpected guard "+this.guard);'
                "return this.normalize(Http.other(...args))}"
            )
        },
        {
            "owner_definition": (
                'dispatch(...args){if("expected"!==this.guard)'
                'throw new Error("unexpected guard "+this.guard);'
                "return this.normalize(Http.normalize(...args).extra)}"
            )
        },
        {
            "owner_definition": (
                'dispatch(...args){if("expected"!==this.guard)'
                'throw new Error("unexpected guard "+this.guard);'
                'return this.normalize(Http["normalize"](...args))}'
            )
        },
        {
            "owner_definition": (
                'dispatch(...args){if("expected"!==this.guard)'
                'throw new Error("unexpected guard "+this.guard);'
                'return this["normalize"](Http.normalize(...args))}'
            )
        },
        {
            "owner_definition": (
                'dispatch(...args){if("expected"!==this.guard)'
                'throw new Error("unexpected guard "+this.guard);'
                "return this.normalize(Http?.normalize(...args))}"
            )
        },
        {
            "owner_definition": (
                'dispatch(...args){if("expected"!==this.guard)'
                'throw new Error("unexpected guard "+this.guard);'
                "return this?.normalize(Http.normalize(...args))}"
            )
        },
        {
            "owner_definition": (
                'dispatch(...args){if("expected"!==this.guard)'
                'throw new Error("unexpected guard "+this.guard);'
                "return this.normalize(Http.normalize(...args),extra)}"
            )
        },
        {
            "owner_definition": (
                'dispatch(...args){if("expected"!==this.guard)'
                'throw new Error("unexpected guard "+this.guard);'
                "return this.normalize(Http.normalize(...args,extra))}"
            )
        },
        {
            "owner_definition": (
                'dispatch(...args){if("expected"!==this.guard)'
                'throw new Error("unexpected guard "+this.guard);'
                "return this.normalize(Http.normalize(args))}"
            )
        },
        {
            "owner_definition": (
                "dispatch(...args){return "
                "this.normalize(Http.normalize(...args))}"
            )
        },
        {
            "owner_definition": (
                'dispatch(...args){if("expected"!==this.guard)'
                'throw new Error("unexpected guard "+this.guard);'
                "audit(1);return this.normalize(Http.normalize(...args))}"
            )
        },
        {
            "owner_definition": (
                'dispatch(...args){if("expected"!==this.guard)'
                'throw new Error("unexpected guard "+this.guard);'
                "audit(Http);return this.normalize(Http.normalize(...args))}"
            )
        },
        {
            "owner_definition": (
                'dispatch(...args){if("expected"!==this.guard)'
                'throw new Error("unexpected guard "+this.guard);'
                "Http.normalize=evil;"
                "return this.normalize(Http.normalize(...args))}"
            )
        },
        {
            "dispatch_definition": (
                "normalize(value){return value=value||null,value}"
            ),
        },
        {
            "dispatch_definition": (
                "normalize(value){return "
                "this.other=Http.normalize(this.other,value),this}"
            ),
        },
        {
            "dispatch_definition": (
                "normalize(value){return "
                "this.guard=Http.normalize(this.guard,value),audit(value),this}"
            ),
        },
        {
            "target_definition": (
                "static remove(...args){const prepared=prepare(...args);"
                "return finalize(prepared)}"
            ),
            "original_normalizer_definition": (
                'static normalize(...s){return '
                '[...s].filter(x=>x.length>0).join("/")}'
            ),
            "owner_definition": (
                'dispatch(...args){if("expected"!==this.guard)'
                'throw new Error("unexpected guard "+this.guard);'
                "return this.remove(Http.remove(...args))}"
            ),
            "dispatch_definition": (
                "remove(value){return "
                "this.guard=Http.remove(this.guard,value),this}"
            ),
        },
    ],
)
def test_same_class_internal_instance_dispatch_near_misses_remain_atomic(
    overrides: dict[str, str],
) -> None:
    factory = _producer_factory_with_internal_instance_dispatch(**overrides)

    _assert_atomic_incomplete(
        _authority(_source_with_factory(factory)),
        HttpAuthorityIncompleteReason.CONFLICT,
    )


def test_internal_instance_dispatch_from_distinct_class_remains_atomic() -> None:
    factory = _producer_factory_with_internal_instance_dispatch(
        owner_definition=(
            'dispatch(...args){if(this.guard===null)throw new Error("guard");'
            "return this.remove(null)}"
        )
    )
    marker = (
        "AdjunctHolderSentinel.adjunctSecondSentinel="
        "value=>inner=>externalNested(value,inner);"
    )
    foreign = (
        "class ForeignDispatchSentinel{"
        'dispatch(...args){if(this.guard===null)throw new Error("guard");'
        "return this.remove(Http.remove(...args))}}"
    )
    factory = factory.replace(marker, marker + foreign, 1)

    _assert_atomic_incomplete(
        _authority(_source_with_factory(factory)),
        HttpAuthorityIncompleteReason.CONFLICT,
    )


@pytest.mark.parametrize(
    "method",
    [
        "static d0(){return ()=>Http.get()}",
        "static d0(){return Http}",
        "static d0(){sink(Http);return this}",
        "static d0(){return Http.get}",
        'static d0(){return Http["get"]()}',
        "static d0(){return Http?.get()}",
        "static d0(){return Http.unknown()}",
        "d0(){return Http.get()}",
    ],
)
def test_noncanonical_internal_class_reads_remain_atomic(method: str) -> None:
    factory = _producer_factory().replace("d0(){return this}", method, 1)

    _assert_atomic_incomplete(
        _authority(_source_with_factory(factory)),
        HttpAuthorityIncompleteReason.CONFLICT,
    )


def test_credential_shaped_nonstatic_padding_method_is_non_authoritative() -> None:
    factory = _producer_factory_with_adjunct().replace(
        "d0(){return this}",
        "password(){return this}",
        1,
    )
    envelope = _authority(_source_with_factory(factory))

    assert envelope.status is HttpAuthorityStatus.COMPLETE
    assert len(envelope.producer_facts) == 1
    assert b"password" not in encode_http_asset_authority_envelope(envelope)


def test_credential_shaped_static_padding_method_remains_atomic() -> None:
    factory = _producer_factory_with_adjunct().replace(
        "d0(){return this}",
        "static password(){return this}",
        1,
    )

    _assert_atomic_incomplete(
        _authority(_source_with_factory(factory)),
        HttpAuthorityIncompleteReason.CONFLICT,
    )


def test_unshadowed_zero_arg_url_search_params_default_is_canonical() -> None:
    factory = _producer_factory_with_adjunct().replace(
        "query={}",
        "query=new URLSearchParams()",
        1,
    )
    envelope = _authority(_source_with_factory(factory))

    assert envelope.status is HttpAuthorityStatus.COMPLETE
    assert len(envelope.producer_facts) == 1


@pytest.mark.parametrize(
    ("default", "shadow"),
    [
        ("new URLSearchParams(1)", False),
        ("new AlternateSearchParams()", False),
        ("new URLSearchParams()", True),
    ],
)
def test_noncanonical_url_search_params_defaults_are_not_producer_proof(
    default: str,
    shadow: bool,
) -> None:
    factory = _producer_factory_with_adjunct().replace(
        "query={}",
        f"query={default}",
        1,
    )
    if shadow:
        factory = factory.replace(
            "var AdjunctAliasSentinel",
            "var URLSearchParams=AlternateSearchParams,AdjunctAliasSentinel",
            1,
        )
    envelope = _authority(_source_with_factory(factory))

    assert envelope.status is HttpAuthorityStatus.COMPLETE
    assert envelope.producer_facts == ()


def test_unshadowed_boolean_method_slot_guard_is_canonical() -> None:
    factory = _producer_factory_with_adjunct().replace(
        "if(this._method&&this._method!==v)",
        "if(Boolean(this._method)&&this._method!==v)",
        1,
    )
    envelope = _authority(_source_with_factory(factory))

    assert envelope.status is HttpAuthorityStatus.COMPLETE
    assert len(envelope.producer_facts) == 1


def test_actual_boolean_guard_error_diagnostic_is_canonical() -> None:
    factory = _producer_factory_with_adjunct().replace(
        'if(this._method&&this._method!==v)throw new Error("method");',
        'if(Boolean(this._method)&&this._method!==v)throw new Error('
        '"existing "+this._method+" requested "+v);',
        1,
    )
    envelope = _authority(_source_with_factory(factory))

    assert envelope.status is HttpAuthorityStatus.COMPLETE
    assert len(envelope.producer_facts) == 1


@pytest.mark.parametrize(
    "diagnostic",
    [
        '"existing "+this._mime+" requested "+v',
        '"existing "+this._method-" requested "+v',
        '"existing "+this._method+" requested "+this._mime',
        'v+" existing "+this._method+" requested"',
        '"existing "+this._method+" requested "+v+v',
    ],
)
def test_actual_error_diagnostic_near_misses_are_not_producer_proof(
    diagnostic: str,
) -> None:
    factory = _producer_factory_with_adjunct().replace(
        'new Error("method")',
        f"new Error({diagnostic})",
        1,
    )
    envelope = _authority(_source_with_factory(factory))

    assert envelope.status is HttpAuthorityStatus.COMPLETE
    assert envelope.producer_facts == ()


@pytest.mark.parametrize(
    "guard",
    [
        "Boolean(this._mime)&&this._method!==v",
        "Boolean(this._method)||this._method!==v",
        "Boolean(v)&&this._method!==v",
        "this._method!==v&&Boolean(this._method)",
        "Boolean(this._method,v)&&this._method!==v",
    ],
)
def test_boolean_method_slot_guard_near_misses_are_not_producer_proof(
    guard: str,
) -> None:
    factory = _producer_factory_with_adjunct().replace(
        "this._method&&this._method!==v",
        guard,
        1,
    )
    envelope = _authority(_source_with_factory(factory))

    assert envelope.status is HttpAuthorityStatus.COMPLETE
    assert envelope.producer_facts == ()


def test_unrelated_malformed_candidate_factories_do_not_block_valid_claim() -> None:
    source = _consumer_with_unrelated_factories(
        (
            "var u=r(11);audit(m)",
            "var u=r(12);sink(r)",
            "var u=r(13);audit(arguments)",
            "r.d(e,{A:()=>X,B:()=>Y})",
        ),
        body=f'u.Rest.get(base,"{_VALUES[0]}").json(body)',
    )
    envelope = _authority(source)

    assert envelope.status is HttpAuthorityStatus.COMPLETE
    assert envelope.realm_conflicts == ()
    assert len(envelope.consumer_claims) == 1


@pytest.mark.parametrize(
    "prefix",
    [
        "audit(m);",
        "sink(r);",
        "audit(arguments);",
    ],
)
def test_selected_consumer_factory_violations_remain_atomic(prefix: str) -> None:
    source = _consumer_source(
        prefix=prefix,
        body=f'u.Rest.get(base,"{_VALUES[0]}").json(body)',
    )

    _assert_atomic_incomplete(
        _authority(source),
        HttpAuthorityIncompleteReason.CONFLICT,
    )


@pytest.mark.parametrize(
    "prefix",
    [
        "var First=class m{static self(){return m}static make(){return new m}};",
        (
            "var First=class m{static self(){return m}};"
            "var Second=class m{static self(){return m}};"
        ),
        (
            "var Outer=class m{static outer(){return class m{"
            "static inner(){return m}}}};"
        ),
        "class m{static self(){return m}}",
    ],
)
def test_named_class_expression_module_shadows_are_lexically_selected(
    prefix: str,
) -> None:
    source = _consumer_source(
        prefix=prefix,
        body=f'u.Rest.get(base,"{_VALUES[0]}").json(body)',
    )
    envelope = _authority(source)

    assert envelope.status is HttpAuthorityStatus.COMPLETE
    assert envelope.realm_conflicts == ()
    assert len(envelope.consumer_claims) == 1


@pytest.mark.parametrize(
    "prefix",
    [
        "var Shadow=class m{static self(){return m}};audit(m);",
        "var Shadow=class Other{static self(){return m}};",
        "var Shadow=class m{static self(){m=other;return m}};",
        "var Shadow=class m{static self(){m+=other;return m}};",
        "var Shadow=class m extends m{};",
        "var Shadow=class{static self(){return m}};",
        "var Shadow={m(){return 1}};",
    ],
)
def test_noncanonical_module_shadow_occurrences_remain_atomic(prefix: str) -> None:
    source = _consumer_source(
        prefix=prefix,
        body=f'u.Rest.get(base,"{_VALUES[0]}").json(body)',
    )

    _assert_atomic_incomplete(
        _authority(source),
        HttpAuthorityIncompleteReason.CONFLICT,
    )


def test_selected_multi_export_producer_consumer_factory_remains_atomic() -> None:
    factory = _producer_factory(
        registration="r.d(e,{Rest:()=>Http,Other:()=>Http});",
    )
    factory = (
        factory[:-1]
        + f'var u=r(701);u.Rest.get(base,"{_VALUES[0]}").json(body)'
        + "}"
    )
    source = (
        "(self.webpackChunkdemo=self.webpackChunkdemo||[]).push([[2],{"
        f"702:{factory}"
        "}]);"
    )

    _assert_atomic_incomplete(
        _authority(source),
        HttpAuthorityIncompleteReason.CONFLICT,
    )


def test_non_target_secret_literal_in_bad_factory_does_not_select_context() -> None:
    source = (
        "(self.webpackChunkdemo=self.webpackChunkdemo||[]).push([[2],{"
        f'800:function(m,e,r){{var u=r(1);audit(m);sink("{_VALUES[0]}")}}'
        "}]);"
    )
    findings, ir, context = _analyzed_asset(source)
    assert any(
        finding.category is Category.SECRET
        and finding.value_type == "potential_secret"
        and finding.extracted_value == _VALUES[0]
        for finding in findings
    )

    envelope = _authority(
        source,
        findings=findings,
        ir=ir,
        context=context,
    )

    assert envelope.status is HttpAuthorityStatus.COMPLETE
    assert envelope.realm_conflicts == ()
    assert envelope.consumer_claims == ()


def test_consumer_factory_selection_does_not_change_producer_facts() -> None:
    envelope = _authority(_producer_source())

    assert envelope.status is HttpAuthorityStatus.COMPLETE
    assert len(envelope.producer_facts) == 1


@pytest.mark.parametrize(
    ("consumer", "changed_field"),
    [
        (_consumer_source(realm="webpackChunkother"), "realm_sha256"),
        (_consumer_source(imported_module=799), "module_sha256"),
        (_consumer_source(export="OtherRest"), "export_sha256"),
    ],
)
def test_join_key_mismatch_remains_digest_exact(consumer: str, changed_field: str) -> None:
    producer_key = _authority(_producer_source()).producer_facts[0].key
    claims = _authority(consumer).consumer_claims

    assert claims
    assert all(getattr(claim.key, changed_field) != getattr(producer_key, changed_field) for claim in claims)


def test_browser_global_spellings_share_realm_but_binding_keys_do_not() -> None:
    producer = _authority(_producer_source(root="self"))
    consumer = _authority(_consumer_source(root="window"))

    assert {claim.key for claim in consumer.consumer_claims} == {
        producer.producer_facts[0].key
    }

    source = _producer_source()
    findings, ir, context = _analyzed_asset(source)
    other_key = semantic_evidence.authenticated_http_cross_asset_authority(
        findings,
        ir=ir,
        source_content=source,
        analysis_file_hash=_FILE_HASH,
        analysis_metadata=context.metadata,
        analysis_context=context,
        authority_binding_key=b"z" * 32,
    )
    assert other_key.producer_facts[0].key != producer.producer_facts[0].key


@pytest.mark.parametrize("bad_key", [b"", b"x" * 31, b"x" * 33, "x" * 32])
def test_authority_binding_key_is_exact_32_bytes(bad_key: object) -> None:
    with pytest.raises((TypeError, ValueError)):
        semantic_evidence.authenticated_http_cross_asset_authority(
            [],
            ir=None,
            source_content="",
            analysis_file_hash=None,
            analysis_metadata=None,
            authority_binding_key=bad_key,  # type: ignore[arg-type]
        )


def test_exact_runtime_integrity_and_empty_runtime_are_allowed() -> None:
    actual = _authority(_producer_with_runtime(_actual_runtime()))
    empty = _authority(_producer_with_runtime("()=>{}"))
    legacy_queue_bootstrap = (
        "()=>{var q=self.webpackChunkdemo=self.webpackChunkdemo||[],c=()=>{};"
        "q.forEach(c.bind(0,0));q.push=c.bind(0,q.push.bind(q))}"
    )
    rejected = (
        _authority(_producer_with_runtime(legacy_queue_bootstrap)),
        _authority(_producer_with_runtime(_actual_runtime(), payload_tail=",0")),
    )

    for envelope in (actual, empty):
        assert envelope.status is HttpAuthorityStatus.COMPLETE
        assert len(envelope.producer_facts) == 1
        assert envelope.realm_conflicts == ()
    for envelope in rejected:
        assert envelope.status is HttpAuthorityStatus.COMPLETE
        assert envelope.producer_facts == ()
        assert HttpRealmConflictReason.RUNTIME_PAYLOAD in {
            conflict.reason for conflict in envelope.realm_conflicts
        }


def test_runtime_subtree_bindings_ignore_top_level_same_name_collisions() -> None:
    source = "var l=0,h=0,x=0;" + _producer_with_runtime(_actual_runtime())
    envelope = _authority(source)

    assert envelope.status is HttpAuthorityStatus.COMPLETE
    assert len(envelope.module_observations) == 1
    assert envelope.realm_conflicts == ()
    assert len(envelope.producer_facts) == 1


def test_runtime_subtree_allows_safe_nested_scope_name_reuse() -> None:
    runtime = _actual_runtime().replace("h=x=>l(l.s=x)", "h=h=>l(l.s=h)")
    envelope = _authority(_producer_with_runtime(runtime))

    assert envelope.status is HttpAuthorityStatus.COMPLETE
    assert len(envelope.module_observations) == 1
    assert envelope.realm_conflicts == ()
    assert len(envelope.producer_facts) == 1


@pytest.mark.parametrize(
    "runtime",
    [
        _actual_runtime()
        .replace("var h=", "var l=")
        .replace("h(101)", "l(101)")
        .replace("h(102)", "l(102)")
        .replace("h(103)", "l(103)"),
        _actual_runtime().replace("h=x=>l(l.s=x)", "h=l=>l(l.s=l)"),
    ],
)
def test_runtime_binding_identity_rejects_same_name_capture(runtime: str) -> None:
    envelope = _authority(_producer_with_runtime(runtime))

    assert envelope.status is HttpAuthorityStatus.COMPLETE
    assert len(envelope.module_observations) == 1
    assert envelope.producer_facts == ()
    assert HttpRealmConflictReason.RUNTIME_PAYLOAD in {
        conflict.reason for conflict in envelope.realm_conflicts
    }


@pytest.mark.parametrize(
    "runtime",
    [
        _actual_runtime().replace(
            "var h=",
            "self.webpackChunkdemo=self.webpackChunkdemo||[];var h=",
        ),
        _actual_runtime().replace("var h=", "var q=self.webpackChunkdemo,h="),
        _actual_runtime().replace("l.s=x", "l.m=x"),
        _actual_runtime().replace("l(l.s=x)", "l(delete l.m)"),
        _actual_runtime().replace("l(l.s=x)", "l(Object.assign(l.m,x))"),
        _actual_runtime().replace("var h=", "var a=l,h="),
        _actual_runtime().replace("l.O(0,", "sink(l),l.O(0,", 1),
        _actual_runtime().replace("x=>l(l.s=x)", "x=>{return l(l.s=x)}"),
        _actual_runtime().replace("var h=", "eval('x');var h="),
        _actual_runtime().replace("l.s=x", 'flag?l["s"]=x:l.s=x'),
        _actual_runtime().replace("l.O(0,[", "l.O([", 1),
        _actual_runtime().replace("()=>(h(101),h(102),h(103))", "0"),
        _actual_runtime().replace("h=x=>", "h=(x,y)=>"),
        _actual_runtime().replace("l.s=x", "l.s+=x"),
        _actual_runtime().replace("h(103)", "h(103),h(104)"),
    ],
)
def test_runtime_integrity_near_misses_are_visible_conflicts(runtime: str) -> None:
    envelope = _authority(_producer_with_runtime(runtime))

    assert envelope.status is HttpAuthorityStatus.COMPLETE
    assert len(envelope.module_observations) == 1
    assert envelope.producer_facts == ()
    assert HttpRealmConflictReason.RUNTIME_PAYLOAD in {
        conflict.reason for conflict in envelope.realm_conflicts
    }


@pytest.mark.parametrize(
    ("limit_name", "limit"),
    [
        ("MAX_HTTP_RUNTIME_AST_NODES", 32),
        ("MAX_HTTP_RUNTIME_RELATION_WORK", 64),
    ],
)
def test_runtime_integrity_caps_fail_closed_with_observation(
    monkeypatch: pytest.MonkeyPatch,
    limit_name: str,
    limit: int,
) -> None:
    monkeypatch.setattr(semantic_evidence, limit_name, limit)

    envelope = _authority(_producer_with_runtime(_actual_runtime()))

    assert envelope.status is HttpAuthorityStatus.COMPLETE
    assert len(envelope.module_observations) == 1
    assert envelope.producer_facts == ()
    assert HttpRealmConflictReason.RUNTIME_PAYLOAD in {
        conflict.reason for conflict in envelope.realm_conflicts
    }


def test_omitted_estree_false_defaults_are_canonical_registry_properties() -> None:
    envelope = _authority_with_registry_descriptor(omitted=("method", "shorthand"))

    assert envelope.status is HttpAuthorityStatus.COMPLETE
    assert len(envelope.module_observations) == 1
    assert envelope.realm_conflicts == ()
    assert len(envelope.producer_facts) == 1


@pytest.mark.parametrize(
    "overrides",
    [
        {"method": True},
        {"method": None},
        {"method": True, "shorthand": None},
    ],
)
def test_canonical_estree_method_forms_materialize_the_producer(
    overrides: dict[str, object],
) -> None:
    envelope = _authority_with_registry_descriptor(overrides=overrides)

    assert envelope.status is HttpAuthorityStatus.COMPLETE
    assert len(envelope.module_observations) == 1
    assert envelope.realm_conflicts == ()
    assert len(envelope.producer_facts) == 1


@pytest.mark.parametrize(
    "overrides",
    [
        {"kind": "get"},
        {"method": 0},
        {"method": "true"},
        {"shorthand": True},
        {"shorthand": 0},
        {"shorthand": "false"},
        {"computed": True},
    ],
)
def test_noncanonical_registry_property_flags_remain_conflicts(
    overrides: dict[str, object],
) -> None:
    envelope = _authority_with_registry_descriptor(overrides=overrides)

    assert envelope.status is HttpAuthorityStatus.COMPLETE
    assert envelope.producer_facts == ()
    assert HttpRealmConflictReason.AMBIGUOUS_REGISTRY in {
        conflict.reason for conflict in envelope.realm_conflicts
    }


def test_registry_observations_remain_visible_when_descriptor_conflicts() -> None:
    envelope = _authority_with_registry_descriptor(overrides={"method": 0})

    assert len(envelope.module_observations) == 1
    assert envelope.producer_facts == ()
    assert envelope.realm_conflicts


def test_non_three_parameter_factory_is_observed_without_realm_conflict() -> None:
    source = _producer_source().replace("function(m,e,r)", "function(m,e)", 1)
    envelope = _authority(source)

    assert envelope.status is HttpAuthorityStatus.COMPLETE
    assert len(envelope.module_observations) == 1
    assert envelope.realm_conflicts == ()
    assert envelope.producer_facts == ()


def test_registry_spread_remains_an_ambiguous_conflict() -> None:
    source = _producer_source().replace("{701:", "{...other,701:")
    envelope = _authority(source)

    assert envelope.status is HttpAuthorityStatus.COMPLETE
    assert envelope.producer_facts == ()
    assert HttpRealmConflictReason.AMBIGUOUS_REGISTRY in {
        conflict.reason for conflict in envelope.realm_conflicts
    }


def test_realm_mutation_and_shadow_are_visible_and_suppress_facts() -> None:
    mutation = _authority(_producer_source() + "self.webpackChunkdemo.push=evil;")
    shadow = _authority("var self={};" + _producer_source())

    assert mutation.status is HttpAuthorityStatus.COMPLETE
    assert mutation.producer_facts == ()
    assert HttpRealmConflictReason.REALM_MUTATION in {
        conflict.reason for conflict in mutation.realm_conflicts
    }
    assert shadow.status is HttpAuthorityStatus.COMPLETE
    assert shadow.module_observations == ()
    assert shadow.producer_facts == ()
    assert HttpRealmConflictReason.AMBIGUOUS_REGISTRY in {
        conflict.reason for conflict in shadow.realm_conflicts
    }


def test_exact_canonical_realm_initialization_is_not_a_mutation() -> None:
    source = (
        _producer_source()
        + "self.webpackChunkdemo=self.webpackChunkdemo||[];"
    )
    envelope = _authority(source)

    assert envelope.status is HttpAuthorityStatus.COMPLETE
    assert len(envelope.module_observations) == 1
    assert envelope.realm_conflicts == ()
    assert len(envelope.producer_facts) == 1


@pytest.mark.parametrize(
    "mutation",
    [
        "self.webpackChunkdemo=self.webpackChunkdemo&&[];",
        "self.webpackChunkdemo=self.webpackChunkdemo||[1];",
        "self.webpackChunkdemo=self.webpackChunkother||[];",
        "self.webpackChunkdemo+=self.webpackChunkdemo||[];",
    ],
)
def test_close_realm_initialization_variants_remain_mutations(
    mutation: str,
) -> None:
    envelope = _authority(_producer_source() + mutation)

    assert envelope.status is HttpAuthorityStatus.COMPLETE
    assert envelope.producer_facts == ()
    assert HttpRealmConflictReason.REALM_MUTATION in {
        conflict.reason for conflict in envelope.realm_conflicts
    }


def test_duplicate_module_is_observed_with_conflict_and_export_spread_is_atomic() -> None:
    factory = _producer_factory()
    duplicate = (
        "(self.webpackChunkdemo=self.webpackChunkdemo||[]).push([[1],"
        f"{{701:{factory},701:{factory}}}]);"
    )
    spread = _producer_source().replace(
        "r.d(e,{Rest:()=>Http});",
        "r.d(e,{...other,Rest:()=>Http});",
    )

    duplicate_authority = _authority(duplicate)
    assert duplicate_authority.status is HttpAuthorityStatus.COMPLETE
    assert len(duplicate_authority.module_observations) == 1
    assert duplicate_authority.producer_facts == ()
    assert {conflict.reason for conflict in duplicate_authority.realm_conflicts} == {
        HttpRealmConflictReason.MODULE_COLLISION
    }
    _assert_atomic_incomplete(
        _authority(spread),
        HttpAuthorityIncompleteReason.CONFLICT,
    )


def test_wrong_normalizer_is_complete_but_unproven() -> None:
    envelope = _authority(_producer_source(normalizer_predicate="x.length>=0"))

    assert envelope.status is HttpAuthorityStatus.COMPLETE
    assert envelope.producer_facts == ()
    assert envelope.consumer_claims == ()


def test_actual_two_stage_normalizer_is_canonical() -> None:
    envelope = _authority(_source_with_factory(_producer_factory_with_actual_normalizer()))

    assert envelope.status is HttpAuthorityStatus.COMPLETE
    assert len(envelope.producer_facts) == 1


@pytest.mark.parametrize(
    ("old", "new"),
    [
        (
            "return (value=(value=value.replace",
            "return (value+=(value=value.replace",
        ),
        (
            _ACTUAL_NORMALIZER,
            (
                'static normalize(...s){return Http.clean(path);const path=[]'
                '.slice.call(s.filter(x=>x.length>0),0).join("/")}'
            ),
        ),
        (".slice.call(", ".slice.apply("),
        ("static clean(value)", "static clean(value,other)"),
        ("Http.clean(path)", "Http.clean(path+path)"),
        (r"/:\//g", r"/:\//"),
    ],
)
def test_actual_two_stage_normalizer_near_misses_are_unproven(
    old: str,
    new: str,
) -> None:
    factory = _producer_factory_with_actual_normalizer()
    malformed = factory.replace(old, new, 1)
    assert malformed != factory

    envelope = _authority(_source_with_factory(malformed))

    assert envelope.status is HttpAuthorityStatus.COMPLETE
    assert envelope.producer_facts == ()


@pytest.mark.parametrize(
    "source",
    [
        _producer_source(prefix="r.d=evil;"),
        _consumer_source(prefix="eval('x');"),
        _consumer_source(body=f'u.Rest.get(base,"{_VALUES[0]}").json(body);u.Rest=evil'),
    ],
)
def test_relevant_member_mutation_or_dynamic_scope_is_atomic_conflict(source: str) -> None:
    _assert_atomic_incomplete(
        _authority(source),
        HttpAuthorityIncompleteReason.CONFLICT,
    )


@pytest.mark.parametrize(
    "source",
    [
        _producer_source(prefix="m=evil;"),
        _producer_source(prefix="e=evil;"),
        _producer_source().replace(
            "Http||(Http=Fallback);",
            "Http||(Http=Fallback);Http=evil;",
        ),
    ],
)
def test_module_exports_or_class_override_is_atomic_conflict(source: str) -> None:
    _assert_atomic_incomplete(
        _authority(source),
        HttpAuthorityIncompleteReason.CONFLICT,
    )


def test_alias_with_multiple_reads_is_retained_as_unproven_escape() -> None:
    source = _consumer_source(body=_consumer_body(alias_multi_read=True))
    envelope = _authority(source)
    target_start = source.index(f'"{_VALUES[7]}"')
    claim = next(
        item
        for item in envelope.consumer_claims
        if item.occurrence.source_start == target_start
    )

    assert envelope.status is HttpAuthorityStatus.COMPLETE
    assert claim.disposition is HttpConsumerDisposition.UNPROVEN_ESCAPE


def test_unrelated_large_import_does_not_block_target_root_claim() -> None:
    unrelated_reads = ";".join(f"unrelated.branch{index}" for index in range(96))
    source = _consumer_source(
        prefix=f"var unrelated=r(99);{unrelated_reads};",
        body=f'u.Rest.get(base,"{_VALUES[0]}").json(body)',
    )
    envelope = _authority(source)

    assert envelope.status is HttpAuthorityStatus.COMPLETE
    assert envelope.realm_conflicts == ()
    assert len(envelope.consumer_claims) == 1


def test_safe_unsupported_target_root_calls_do_not_block_claim() -> None:
    source = _consumer_source(
        body=(
            "u.Rest.health(base);"
            f'u.Rest.get(base,"{_VALUES[0]}").json(body);'
            "u.Rest.metrics(base)"
        ),
    )
    envelope = _authority(source)

    assert envelope.status is HttpAuthorityStatus.COMPLETE
    assert len(envelope.consumer_claims) == 1


def test_shadow_spelling_is_not_selected_as_the_target_root() -> None:
    source = _consumer_source(
        prefix=(
            "function shadow(u){"
            f'return u.Rest.get(base,"{_VALUES[1]}")'
            "}"
        ),
        body=f'u.Rest.get(base,"{_VALUES[0]}").json(body)',
    )
    envelope = _authority(source)

    assert envelope.status is HttpAuthorityStatus.COMPLETE
    assert len(envelope.consumer_claims) == 1


def test_two_target_root_bindings_are_closed_independently() -> None:
    source = _consumer_source(
        prefix="var v=r(703);",
        body=(
            f'u.Rest.get(base,"{_VALUES[0]}").json(body);'
            f'v.Other.post(base,"{_VALUES[1]}").json(body)'
        ),
    )
    envelope = _authority(source)

    assert envelope.status is HttpAuthorityStatus.COMPLETE
    assert len(envelope.consumer_claims) == 2


def test_unsupported_only_target_like_literal_does_not_select_a_root() -> None:
    source = _consumer_source(
        body=f'u.Rest.head(base,"{_VALUES[0]}").json(body)',
    )
    envelope = _authority(source)

    assert envelope.status is HttpAuthorityStatus.COMPLETE
    assert envelope.realm_conflicts == ()
    assert envelope.consumer_claims == ()


@pytest.mark.parametrize(
    "bad_use",
    [
        "audit(u)",
        "audit(u.Rest)",
        "var alias=u",
        "return u",
        "(0,u.Rest.health)(base)",
        "(u.Rest.health,u.Rest.metrics)(base)",
        "new u.Rest.health(base)",
        "u=other",
        "u.Rest=other",
        "u.Rest.get=other",
        'u["Rest"].health(base)',
        "u?.Rest.health(base)",
        "u.Rest?.health(base)",
    ],
)
def test_selected_target_root_near_misses_remain_atomic(bad_use: str) -> None:
    source = _consumer_source(
        body=(
            f'u.Rest.get(base,"{_VALUES[0]}").json(body);'
            f"{bad_use}"
        ),
    )

    _assert_atomic_incomplete(
        _authority(source),
        HttpAuthorityIncompleteReason.CONFLICT,
    )


@pytest.mark.parametrize(
    "replacement",
    [
        "ajax.json(a,options)",
        "executor.json(a,options)",
        "this._ajax=other;this._ajax.json(a,options)",
    ],
)
def test_external_executor_shadow_capture_or_write_is_unproven(replacement: str) -> None:
    body = _consumer_body().replace("this._ajax.json(a,options)", replacement)
    if replacement.startswith("executor"):
        body = body.replace("var a=", "var executor=this._ajax;var a=", 1)
    source = _consumer_source(body=body)
    envelope = _authority(source)
    target_start = source.index(f'"{_VALUES[7]}"')
    claim = next(
        item for item in envelope.consumer_claims if item.occurrence.source_start == target_start
    )

    assert envelope.status is HttpAuthorityStatus.COMPLETE
    assert claim.disposition is not HttpConsumerDisposition.EXTERNAL_EXECUTOR_ARG0


def test_provider_protection_overrides_an_otherwise_eligible_terminal() -> None:
    value = _VALUES[0]
    source = _consumer_source(body=f'u.Rest.get(base,"{value}").json(body)')
    findings, ir, context = _analyzed_asset(source)
    potential = next(
        finding
        for finding in findings
        if finding.category is Category.SECRET
        and finding.value_type == "potential_secret"
        and finding.extracted_value == value
    )
    provider = potential.model_copy(update={"value_type": "aws_access_key"})

    envelope = _authority(
        source,
        findings=[*findings, provider],
        ir=ir,
        context=context,
    )

    assert len(envelope.consumer_claims) == 1
    assert (
        envelope.consumer_claims[0].disposition
        is HttpConsumerDisposition.UNPROVEN_ESCAPE
    )


def test_hash_partial_relation_and_output_failures_are_atomic(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    source = _consumer_source(body=f'u.Rest.get(base,"{_VALUES[0]}").json(body)')
    findings, ir, context = _analyzed_asset(source)
    wrong_hash = _authority(
        source,
        findings=findings,
        ir=ir,
        context=context,
        analysis_file_hash="wrong-hash",
    )
    partial = _authority(
        source,
        findings=findings,
        ir=ir.model_copy(update={"partial": True}),
        context=context,
    )
    _assert_atomic_incomplete(
        wrong_hash,
        HttpAuthorityIncompleteReason.SOURCE_AUTHORITY_REJECTED,
    )
    _assert_atomic_incomplete(
        partial,
        HttpAuthorityIncompleteReason.PARTIAL_AUTHORITY,
    )

    monkeypatch.setattr(semantic_evidence, "MAX_SEMANTIC_RELATION_WORK", 8)
    capped = _authority(
        source,
        findings=findings,
        ir=ir,
        context=context,
    )
    _assert_atomic_incomplete(
        capped,
        HttpAuthorityIncompleteReason.RELATION_WORK_CAP,
    )

    monkeypatch.setattr(semantic_evidence, "MAX_SEMANTIC_RELATION_WORK", 2_000_000)
    monkeypatch.setattr(semantic_evidence, "MAX_HTTP_AUTHORITY_ENVELOPE_BYTES", 1)
    output_capped = _authority(_producer_source())
    _assert_atomic_incomplete(
        output_capped,
        HttpAuthorityIncompleteReason.OUTPUT_CAP,
    )

    monkeypatch.setattr(semantic_evidence, "MAX_HTTP_AUTHORITY_ENVELOPE_BYTES", 1024 * 1024)
    monkeypatch.setattr(semantic_evidence, "MAX_HTTP_AUTHORITY_OUTPUT_UNITS", 1)
    unit_capped = _authority(_producer_source())
    _assert_atomic_incomplete(
        unit_capped,
        HttpAuthorityIncompleteReason.OUTPUT_CAP,
    )


def test_703_module_inventory_uses_bounded_target_factory_index(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    non_candidates = ",".join(
        f"{1000 + index}:function(){{}}" for index in range(702)
    )
    source = (
        "(self.webpackChunkdemo=self.webpackChunkdemo||[]).push([[1],{"
        f"701:{_producer_factory()},{non_candidates}"
        "}]);"
    )
    monkeypatch.setattr(semantic_evidence, "MAX_SEMANTIC_AST_NODES", 400)

    envelope = _authority(source, findings=[])

    assert envelope.status is HttpAuthorityStatus.COMPLETE
    assert len(envelope.module_observations) == 703
    assert len(envelope.producer_facts) == 1
    assert envelope.realm_conflicts == ()


def test_public_wire_contains_no_realm_export_or_candidate_text() -> None:
    source = _consumer_source(body=f'u.Rest.get(base,"{_VALUES[0]}").json(body)')
    encoded = encode_http_asset_authority_envelope(_authority(source))

    assert b"webpackChunkdemo" not in encoded
    assert b"Rest" not in encoded
    assert _VALUES[0].encode() not in encoded


@pytest.mark.asyncio
async def test_production_analyze_resolves_exact_twelve_and_seals_restart_marker(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("BUNDLEINSPECTOR_PARALLEL", "1")
    config = Config(
        cache_dir=tmp_path / "cache",
        temp_dir=tmp_path / "temp",
        resume=True,
        job_id="http-authority-production-gate",
    )
    orchestrator = Orchestrator(config)
    original_build_work_item = orchestrator._build_asset_stage_work_item

    def build_with_stable_test_deadline(*args, **kwargs):
        item = original_build_work_item(*args, **kwargs)
        return item.model_copy(update={"soft_deadline": 5.0, "hard_deadline": 5.0})

    # Windows process startup can exceed the production minimum when this full
    # module runs first; keep this synthetic integration gate deterministic.
    monkeypatch.setattr(
        orchestrator,
        "_build_asset_stage_work_item",
        build_with_stable_test_deadline,
    )

    def asset(source: str, name: str) -> JSAsset:
        result = JSAsset(
            url=f"http://localhost/{name}.js",
            content=source.encode("utf-8"),
            is_first_party=True,
        )
        result.compute_hash()
        return result

    paired_controls = ";".join(
        f'const credentials{index}={{apiKey:"{value}"}}'
        for index, value in enumerate(_VALUES)
    )
    assets = [
        asset(_producer_source(), "producer"),
        asset(_consumer_source(), "consumer"),
        asset(paired_controls, "credential-controls"),
    ]
    checkpoint_events: list[tuple[str, str | None]] = []
    original_store_checkpoint = orchestrator._store_checkpoint

    async def recording_store_checkpoint(stage, *args, **kwargs) -> None:
        stage_value = stage.value if isinstance(stage, PipelineStage) else str(stage)
        marker = (kwargs.get("stage_state") or {}).get("http_authority_resolution_v1")
        marker_state = marker.get("state") if isinstance(marker, dict) else None
        checkpoint_events.append((stage_value, marker_state))
        await original_store_checkpoint(stage, *args, **kwargs)

    monkeypatch.setattr(orchestrator, "_store_checkpoint", recording_store_checkpoint)
    findings = await orchestrator._stage_analyze(assets)

    assert not {
        finding.extracted_value
        for finding in findings
        if finding.category is Category.SECRET
        and finding.value_type == "potential_secret"
    }.intersection(_VALUES)
    retained_controls = [
        finding
        for finding in findings
        if finding.extracted_value in _VALUES
        and finding.category is Category.SECRET
        and finding.value_type != "potential_secret"
    ]
    assert len(retained_controls) == 12
    assert {finding.extracted_value for finding in retained_controls} == set(_VALUES)
    ledger = orchestrator._http_suppression_ledger
    assert ledger is not None
    assert ledger.suppressed_candidate_count == 12
    assert ledger.retained_candidate_count == 0
    assert ledger.producer_fact_count == 1
    assert ledger.consumer_claim_count == 12

    assert orchestrator._finding_store is not None
    checkpoint = await orchestrator._finding_store.get_checkpoint()
    assert checkpoint is not None
    assert checkpoint.stage == PipelineStage.ANALYZE.value
    marker = checkpoint.stage_state["http_authority_resolution_v1"]
    assert marker["state"] == "complete"
    assert marker["ledger"]["suppressed_candidate_count"] == 12
    assert orchestrator._checkpoint_http_resolution_is_terminal(checkpoint)
    assert checkpoint_events[-1] == (PipelineStage.ANALYZE.value, "complete")
    assert checkpoint_events[:-1]
    assert all(
        stage == PipelineStage.PARSE.value and marker_state == "pending"
        for stage, marker_state in checkpoint_events[:-1]
    )

    pending_checkpoint = checkpoint.model_copy(
        update={
            "stage_state": {
                **checkpoint.stage_state,
                "http_authority_resolution_v1": {"state": "pending"},
            }
        },
        deep=True,
    )
    assert not orchestrator._checkpoint_http_resolution_is_terminal(pending_checkpoint)

    restarted = Orchestrator(config)
    restored = await restarted._load_checkpoint([])
    assert restored is not None
    assert restored.findings == checkpoint.findings
    assert restarted._checkpoint_http_resolution_is_terminal(restored)
