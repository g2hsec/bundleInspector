"""Exact-cell, external-root, and bounded-Get authority for EndpointDetector."""

from __future__ import annotations

import hashlib
import json
import re
import subprocess
import sys
from collections import Counter
from dataclasses import dataclass, field, replace
from functools import cache
from typing import Any, TypeAlias

import pytest

from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.detectors import endpoints as endpoints_module
from bundleInspector.rules.detectors.endpoints import EndpointDetector
from tests.fixtures.wpa_lane_support import authenticated

_DYNAMIC = "${dynamic}"
_CAPTURE_LIMIT = 4_096
_NODE_TIMEOUT_SECONDS = 30
_SCANNER_TIMEOUT_SECONDS = 420

_JsonScalar: TypeAlias = bool | int | str | None
_EndpointRow: TypeAlias = tuple[str, str]
_Snapshot: TypeAlias = tuple[tuple[_EndpointRow, ...], tuple[dict[str, object], ...]]
_RegistryMetrics: TypeAlias = tuple[int, int, int, int, int]


@dataclass(frozen=True, slots=True)
class _Scenario:
    requests: tuple[str, ...]
    globals: tuple[tuple[str, _JsonScalar], ...] = ()
    host_action: str = ""
    host_value: str | None = None
    host_member: str = "url"
    box_throws: bool = False
    throw_name: str | None = None
    registry_metrics: _RegistryMetrics | None = None


@dataclass(frozen=True, slots=True)
class _Case:
    case_id: str
    family: str
    source: str = field(repr=False)
    expected_endpoints: tuple[_EndpointRow, ...] = ()
    scenarios: tuple[_Scenario, ...] = ()
    forbidden_endpoints: tuple[str, ...] = ()
    expected_events: tuple[dict[str, object], ...] = ()
    cap_kind: str = ""
    root_count: int = 0


@dataclass(frozen=True, slots=True)
class _WorkerObservation:
    digest: str
    events_are_private: bool
    reaped: bool


def _scenario(
    *requests: str,
    globals: tuple[tuple[str, _JsonScalar], ...] = (),
    host_action: str = "",
    host_value: str | None = None,
    host_member: str = "url",
    box_throws: bool = False,
    throw_name: str | None = None,
    registry_metrics: _RegistryMetrics | None = None,
) -> _Scenario:
    return _Scenario(
        requests=requests,
        globals=globals,
        host_action=host_action,
        host_value=host_value,
        host_member=host_member,
        box_throws=box_throws,
        throw_name=throw_name,
        registry_metrics=registry_metrics,
    )


@cache
def _generator_capture_source() -> str:
    identifier_count = _CAPTURE_LIMIT
    noise = "void [" + ",".join("globalThis" for _ in range(identifier_count - 2)) + "];"
    return (
        'let target="/api/outer-canary";let make;'
        '{let target="/api/generator-limit";make=function*(){'
        + noise
        + "yield 0;fetch(target)}}{const it=make();it.next();it.next()}"
    )


@cache
def _root_cap_source(root_count: int) -> str:
    prefix = (
        'let x="/api/decoy",y="/api/root-before";'
        'const cx=()=>x="/api/decoy-after",cy=()=>y="/api/root-after";'
    )
    roots = "".join(
        f"globalThis.r{index}={'cy' if index == root_count - 1 else 'cx'};"
        for index in range(root_count)
    )
    return prefix + roots + "String(globalThis.box.x);fetch(y)"


@cache
def _anonymous_root_cap_source(root_count: int) -> str:
    prefix = 'let x=0,y="/api/anonymous-before";'
    roots = "globalThis.run(()=>x=1);" * (root_count - 1)
    last = 'globalThis.run(()=>y="/api/anonymous-after");'
    return prefix + roots + last + "String(globalThis.box.x);fetch(y)"


@cache
def _combined_root_cap_source(root_count: int, *, observable_get: bool = True) -> str:
    keyed_count = _CAPTURE_LIMIT // 2
    anonymous_count = root_count - keyed_count
    prefix = 'let x=0,y="/api/combined-before";'
    keyed = "".join(f"globalThis.r{index}=()=>x=1;" for index in range(keyed_count))
    anonymous = "globalThis.run(()=>x=1);" * (anonymous_count - 1)
    last = 'globalThis.run(()=>y="/api/combined-after");'
    get = "String(globalThis.box.x);" if observable_get else ""
    return prefix + keyed + anonymous + last + get + "fetch(y)"


@cache
def _repeated_root_cap_source(registration_count: int) -> str:
    prefix = 'let y="/api/repeated-before";const cb=()=>y="/api/repeated-after";globalThis.r0=cb;'
    roots = "globalThis.run(cb);" * registration_count
    return prefix + roots + "String(globalThis.box.x);fetch(y)"


def _limit_event() -> dict[str, object]:
    return {
        "component": "endpoint_detector",
        "rule_id": "endpoint-detector",
        "phase": "http_provenance",
        "reason": "provenance_budget_exhausted",
        "partial_results": True,
        "limit": _CAPTURE_LIMIT,
        "coverage_preserved": True,
    }


_CASES = (
    _Case(
        "cell01-const-compound-rhs",
        "putvalue",
        'const x="/api/compound-before";try{x+=(fetch("/api/compound-rhs"),"w");'
        'fetch("/api/compound-dead")}catch{}fetch("/api/compound-live")',
        (("/api/compound-live", "high"), ("/api/compound-rhs", "high")),
        (_scenario("/api/compound-rhs", "/api/compound-live"),),
        ("/api/compound-before", "/api/compound-dead"),
    ),
    _Case(
        "cell02-const-logical-short",
        "putvalue",
        'const x=false;try{x&&=fetch("/api/logical-short-dead")}catch{}'
        'fetch("/api/logical-short-live")',
        (("/api/logical-short-live", "high"),),
        (_scenario("/api/logical-short-live"),),
        ("/api/logical-short-dead",),
    ),
    _Case(
        "cell03-const-logical-taken",
        "putvalue",
        'const x=true;try{x&&=fetch("/api/logical-taken-rhs");'
        'fetch("/api/logical-taken-dead")}catch{}fetch("/api/logical-taken-live")',
        (("/api/logical-taken-live", "high"), ("/api/logical-taken-rhs", "high")),
        (_scenario("/api/logical-taken-rhs", "/api/logical-taken-live"),),
        ("/api/logical-taken-dead",),
    ),
    _Case(
        "cell04-const-update-coercion",
        "putvalue",
        'const x={valueOf(){fetch("/api/update-coercion");return 1}};'
        'try{x++;fetch("/api/update-dead")}catch{}fetch("/api/update-live")',
        (("/api/update-coercion", "high"), ("/api/update-live", "high")),
        (_scenario("/api/update-coercion", "/api/update-live"),),
        ("/api/update-dead",),
    ),
    _Case(
        "cell05-destructure-partial",
        "putvalue",
        'let a="/api/a-old",b="/api/b-old";const locked=0;'
        'try{[a,locked,b]=["/api/a-new",1,"/api/b-new"]}catch{}fetch(a);fetch(b)',
        (("/api/a-new", "high"), ("/api/b-old", "high")),
        (_scenario("/api/a-new", "/api/b-old"),),
        ("/api/a-old", "/api/b-new"),
    ),
    _Case(
        "cell06-cross-clone-callback",
        "capture",
        'let x="/api/cross-before";function invoke(cb){x="/api/cross-after";cb()}'
        "invoke(()=>fetch(x))",
        (("/api/cross-after", "high"),),
        (_scenario("/api/cross-after"),),
        ("/api/cross-before",),
    ),
    _Case(
        "cell07-joined-watcher",
        "capture",
        'let x="/api/join-before";let set;if(globalThis.flag)'
        'set=()=>{x="/api/join-a"};else set=()=>{x="/api/join-b"};'
        "const read=()=>fetch(x);set();read()",
        (("/api/join-a", "high"), ("/api/join-b", "high")),
        (
            _scenario("/api/join-b", globals=(("flag", False),)),
            _scenario("/api/join-a", globals=(("flag", True),)),
        ),
        ("/api/join-before", _DYNAMIC),
    ),
    _Case(
        "cell08-generator-after-iterator",
        "generator",
        'let x="/api/generator-before";function* send(){yield 0;fetch(x)}'
        'const it=send();it.next();x="/api/generator-after";it.next()',
        (("/api/generator-after", "high"),),
        (_scenario("/api/generator-after"),),
        ("/api/generator-before",),
    ),
    _Case(
        "cell09-generator-exact-4096",
        "generator",
        _generator_capture_source(),
        (("/api/generator-limit", "high"),),
        (_scenario("/api/generator-limit"),),
        ("/api/outer-canary",),
        cap_kind="generator",
    ),
    _Case(
        "root01-scalar-read-only",
        "root-control",
        'const x="/api/scalar-read-only";globalThis.mutate=()=>x;String(globalThis.box.x);fetch(x)',
        (("/api/scalar-read-only", "high"),),
        (
            _scenario("/api/scalar-read-only"),
            _scenario("/api/scalar-read-only", host_action="call:mutate"),
        ),
    ),
    _Case(
        "root02-aggregate-read-only",
        "root-control",
        'const a=["/api/aggregate-read-only"];globalThis.mutate=()=>a.length;'
        "String(globalThis.box.x);fetch(a[0])",
        (("/api/aggregate-read-only", "high"),),
        (
            _scenario("/api/aggregate-read-only"),
            _scenario("/api/aggregate-read-only", host_action="call:mutate"),
        ),
    ),
    _Case(
        "root03-direct-aggregate",
        "root-direct",
        'const a={url:"/api/direct-before"};globalThis.shared=a;'
        "String(globalThis.box.x);fetch(a.url)",
        ((_DYNAMIC, "low"),),
        (
            _scenario("/api/direct-before"),
            _scenario(
                "/api/direct-after",
                host_action="set:shared.url",
                host_value="/api/direct-after",
            ),
        ),
        ("/api/direct-before", "/api/direct-after"),
    ),
    _Case(
        "root04-literal-dead-publication",
        "root-control",
        'let x="/api/dead-kept";if(false)globalThis.mutate=()=>{x="/api/dead-mutated"};'
        "String(globalThis.box.x);fetch(x)",
        (("/api/dead-kept", "high"),),
        (
            _scenario("/api/dead-kept"),
            _scenario("/api/dead-kept", host_action="call:mutate"),
        ),
        ("/api/dead-mutated",),
    ),
    _Case(
        "root05-mutator-overwritten-read-only",
        "root-control",
        'let x="/api/overwrite-kept";globalThis.mutate=()=>{x="/api/overwrite-mutated"};'
        "globalThis.mutate=()=>x;String(globalThis.box.x);fetch(x)",
        (("/api/overwrite-kept", "high"),),
        (
            _scenario("/api/overwrite-kept"),
            _scenario("/api/overwrite-kept", host_action="call:mutate"),
        ),
        ("/api/overwrite-mutated",),
    ),
    _Case(
        "root06-configurable-delete",
        "root-control",
        'let x="/api/delete-kept";Object.defineProperty(globalThis,"mutate",'
        '{value:()=>{x="/api/delete-mutated"},configurable:true});'
        "delete globalThis.mutate;String(globalThis.box.x);fetch(x)",
        (("/api/delete-kept", "high"),),
        (
            _scenario("/api/delete-kept"),
            _scenario("/api/delete-kept", host_action="call:mutate"),
        ),
        ("/api/delete-mutated",),
    ),
    _Case(
        "root07-nonconfigurable-delete",
        "root-direct",
        'let x="/api/nonconfig-before";Object.defineProperty(globalThis,"mutate",'
        '{value:()=>{x="/api/nonconfig-after"},configurable:false});'
        "delete globalThis.mutate;String(globalThis.box.x);fetch(x)",
        ((_DYNAMIC, "low"),),
        (
            _scenario("/api/nonconfig-before"),
            _scenario("/api/nonconfig-after", host_action="call:mutate"),
        ),
        ("/api/nonconfig-before", "/api/nonconfig-after"),
    ),
    _Case(
        "root08-branch-root-join",
        "root-direct",
        'let x="/api/join-before";if(globalThis.mode===1)'
        'globalThis.mutate=()=>{x="/api/join-after"};else if(globalThis.mode===2)'
        "globalThis.mutate=()=>x;String(globalThis.box.x);fetch(x)",
        ((_DYNAMIC, "low"),),
        (
            _scenario("/api/join-before", globals=(("mode", 0),)),
            _scenario(
                "/api/join-before",
                globals=(("mode", 0),),
                host_action="call:mutate",
            ),
            _scenario("/api/join-before", globals=(("mode", 1),)),
            _scenario(
                "/api/join-after",
                globals=(("mode", 1),),
                host_action="call:mutate",
            ),
            _scenario("/api/join-before", globals=(("mode", 2),)),
            _scenario(
                "/api/join-before",
                globals=(("mode", 2),),
                host_action="call:mutate",
            ),
        ),
        ("/api/join-before", "/api/join-after"),
    ),
    _Case(
        "root09-object-assign",
        "root-writer",
        'let x="/api/assign-before";Object.assign(globalThis,'
        '{mutate:()=>{x="/api/assign-after"}});String(globalThis.box.x);fetch(x)',
        ((_DYNAMIC, "low"),),
        (
            _scenario("/api/assign-before"),
            _scenario("/api/assign-after", host_action="call:mutate"),
        ),
        ("/api/assign-before", "/api/assign-after"),
    ),
    _Case(
        "root10-object-define-property",
        "root-writer",
        'let x="/api/define-before";Object.defineProperty(globalThis,"mutate",'
        '{value:()=>{x="/api/define-after"},configurable:true});'
        "String(globalThis.box.x);fetch(x)",
        ((_DYNAMIC, "low"),),
        (
            _scenario("/api/define-before"),
            _scenario("/api/define-after", host_action="call:mutate"),
        ),
        ("/api/define-before", "/api/define-after"),
    ),
    _Case(
        "root11-object-define-properties",
        "root-writer",
        'let x="/api/defines-before";Object.defineProperties(globalThis,'
        '{mutate:{value:()=>{x="/api/defines-after"},configurable:true}});'
        "String(globalThis.box.x);fetch(x)",
        ((_DYNAMIC, "low"),),
        (
            _scenario("/api/defines-before"),
            _scenario("/api/defines-after", host_action="call:mutate"),
        ),
        ("/api/defines-before", "/api/defines-after"),
    ),
    _Case(
        "root12-reflect-set",
        "root-writer",
        'let x="/api/reflect-before";Reflect.set(globalThis,"mutate",'
        '()=>{x="/api/reflect-after"});String(globalThis.box.x);fetch(x)',
        ((_DYNAMIC, "low"),),
        (
            _scenario("/api/reflect-before"),
            _scenario("/api/reflect-after", host_action="call:mutate"),
        ),
        ("/api/reflect-before", "/api/reflect-after"),
    ),
    _Case(
        "root13-unknown-get-mutate-throw",
        "root-get",
        'let x="/api/throw-before";globalThis.mutate=()=>{x="/api/throw-after"};'
        "try{String(globalThis.box.x)}catch{}fetch(x)",
        ((_DYNAMIC, "low"),),
        (
            _scenario("/api/throw-before", box_throws=True),
            _scenario(
                "/api/throw-after",
                host_action="call:mutate",
                box_throws=True,
            ),
        ),
        ("/api/throw-before", "/api/throw-after"),
    ),
    _Case(
        "root14-computed-host-key",
        "root-get",
        'let x="/api/computed-before";globalThis[globalThis.key]'
        '=()=>{x="/api/computed-after"};String(globalThis.box.x);fetch(x)',
        ((_DYNAMIC, "low"),),
        (
            _scenario("/api/computed-before", globals=(("key", "mutate"),)),
            _scenario(
                "/api/computed-after",
                globals=(("key", "mutate"),),
                host_action="call:mutate",
            ),
        ),
        ("/api/computed-before", "/api/computed-after"),
    ),
    _Case(
        "root15-nested-self-cycle",
        "root-get",
        'let x="/api/cycle-before";const root={};root.self=root;'
        'root.cb=()=>{x="/api/cycle-after"};globalThis.registry=root;'
        "String(globalThis.box.x);fetch(x)",
        ((_DYNAMIC, "low"),),
        (
            _scenario("/api/cycle-before"),
            _scenario("/api/cycle-after", host_action="call:registry.cb"),
        ),
        ("/api/cycle-before", "/api/cycle-after"),
    ),
    _Case(
        "root16-exact-4096",
        "root-cap",
        _root_cap_source(_CAPTURE_LIMIT),
        ((_DYNAMIC, "low"),),
        (
            _scenario(
                "/api/root-before",
                registry_metrics=(_CAPTURE_LIMIT, 0, 0, _CAPTURE_LIMIT, 1),
            ),
            _scenario(
                "/api/root-after",
                host_action=f"call:r{_CAPTURE_LIMIT - 1}",
                registry_metrics=(_CAPTURE_LIMIT, 0, 0, _CAPTURE_LIMIT, 1),
            ),
        ),
        ("/api/root-before", "/api/root-after", "/api/decoy", "/api/decoy-after"),
        cap_kind="root",
        root_count=_CAPTURE_LIMIT,
    ),
    _Case(
        "root17-first-4097-overflow",
        "root-cap",
        _root_cap_source(_CAPTURE_LIMIT + 1),
        ((_DYNAMIC, "low"),),
        (
            _scenario(
                "/api/root-before",
                registry_metrics=(
                    _CAPTURE_LIMIT + 1,
                    0,
                    0,
                    _CAPTURE_LIMIT + 1,
                    1,
                ),
            ),
            _scenario(
                "/api/root-after",
                host_action=f"call:r{_CAPTURE_LIMIT}",
                registry_metrics=(
                    _CAPTURE_LIMIT + 1,
                    0,
                    0,
                    _CAPTURE_LIMIT + 1,
                    1,
                ),
            ),
        ),
        ("/api/root-before", "/api/root-after", "/api/decoy", "/api/decoy-after"),
        (_limit_event(),),
        cap_kind="root",
        root_count=_CAPTURE_LIMIT + 1,
    ),
    _Case(
        "root18-overwrite-sibling-survives",
        "root-key-lifecycle",
        'let kept="/api/overwrite-sibling-kept",live="/api/overwrite-sibling-before";'
        'globalThis.first=()=>{kept="/api/overwrite-sibling-dead"};'
        'globalThis.second=()=>{live="/api/overwrite-sibling-after"};'
        "globalThis.first=()=>kept;String(globalThis.box.x);fetch(kept);fetch(live)",
        ((_DYNAMIC, "low"), ("/api/overwrite-sibling-kept", "high")),
        (
            _scenario("/api/overwrite-sibling-kept", "/api/overwrite-sibling-before"),
            _scenario(
                "/api/overwrite-sibling-kept",
                "/api/overwrite-sibling-before",
                host_action="call:first",
            ),
            _scenario(
                "/api/overwrite-sibling-kept",
                "/api/overwrite-sibling-after",
                host_action="call:second",
            ),
        ),
        (
            "/api/overwrite-sibling-dead",
            "/api/overwrite-sibling-before",
            "/api/overwrite-sibling-after",
        ),
    ),
    _Case(
        "root19-delete-sibling-survives",
        "root-key-lifecycle",
        'let kept="/api/delete-sibling-kept",live="/api/delete-sibling-before";'
        'Object.defineProperty(globalThis,"first",{value:()=>'
        '{kept="/api/delete-sibling-dead"},configurable:true});'
        'globalThis.second=()=>{live="/api/delete-sibling-after"};delete globalThis.first;'
        "String(globalThis.box.x);fetch(kept);fetch(live)",
        ((_DYNAMIC, "low"), ("/api/delete-sibling-kept", "high")),
        (
            _scenario("/api/delete-sibling-kept", "/api/delete-sibling-before"),
            _scenario(
                "/api/delete-sibling-kept",
                "/api/delete-sibling-before",
                host_action="call:first",
            ),
            _scenario(
                "/api/delete-sibling-kept",
                "/api/delete-sibling-after",
                host_action="call:second",
            ),
        ),
        (
            "/api/delete-sibling-dead",
            "/api/delete-sibling-before",
            "/api/delete-sibling-after",
        ),
    ),
    _Case(
        "root20-captured-member-update",
        "root-effect",
        'const state={url:"/api/update-before",safe:"/api/update-safe"};'
        'globalThis.mutate=()=>state.url+="/v2";String(globalThis.box.x);'
        "fetch(state.safe);fetch(state.url)",
        ((_DYNAMIC, "low"), ("/api/update-safe", "high")),
        (
            _scenario("/api/update-safe", "/api/update-before"),
            _scenario(
                "/api/update-safe",
                "/api/update-before/v2",
                host_action="call:mutate",
            ),
        ),
        ("/api/update-before", "/api/update-before/v2"),
    ),
    _Case(
        "root21-captured-member-delete",
        "root-effect",
        'const state={url:"/api/member-delete-before",safe:"/api/member-delete-safe"};'
        "globalThis.mutate=()=>delete state.url;String(globalThis.box.x);"
        'fetch(state.safe);fetch(state.url||"/api/member-delete-after")',
        ((_DYNAMIC, "low"), ("/api/member-delete-safe", "high")),
        (
            _scenario("/api/member-delete-safe", "/api/member-delete-before"),
            _scenario(
                "/api/member-delete-safe",
                "/api/member-delete-after",
                host_action="call:mutate",
            ),
        ),
        ("/api/member-delete-before", "/api/member-delete-after"),
    ),
    _Case(
        "root22-captured-array-push",
        "root-effect",
        'const routes=["/api/push-safe"];globalThis.mutate=()=>'
        'routes.push("/api/push-after");String(globalThis.box.x);'
        'fetch(routes[0]);fetch(routes[1]||"/api/push-before")',
        ((_DYNAMIC, "low"), ("/api/push-safe", "high")),
        (
            _scenario("/api/push-safe", "/api/push-before"),
            _scenario("/api/push-safe", "/api/push-after", host_action="call:mutate"),
        ),
        ("/api/push-before", "/api/push-after"),
    ),
    _Case(
        "root23-wrapper-calls-free-writer",
        "root-effect",
        'let value="/api/free-before",safe="/api/free-safe";function write()'
        '{value="/api/free-after"}globalThis.run(()=>write());'
        "String(globalThis.box.x);fetch(safe);fetch(value)",
        ((_DYNAMIC, "low"), ("/api/free-safe", "high")),
        (
            _scenario("/api/free-safe", "/api/free-before"),
            _scenario(
                "/api/free-safe",
                "/api/free-after",
                host_action="call-escaped:last",
            ),
        ),
        ("/api/free-before", "/api/free-after"),
    ),
    _Case(
        "root24-returned-captured-aggregate",
        "root-effect",
        'const state={url:"/api/returned-before"},safe={url:"/api/returned-safe"};'
        "globalThis.mutate=()=>state;String(globalThis.box.x);"
        "fetch(safe.url);fetch(state.url)",
        ((_DYNAMIC, "low"), ("/api/returned-safe", "high")),
        (
            _scenario("/api/returned-safe", "/api/returned-before"),
            _scenario(
                "/api/returned-safe",
                "/api/returned-after",
                host_action="return-set:mutate",
                host_value="/api/returned-after",
            ),
        ),
        ("/api/returned-before", "/api/returned-after"),
    ),
    _Case(
        "root25-anonymous-exact-4096",
        "root-cap-anonymous",
        _anonymous_root_cap_source(_CAPTURE_LIMIT),
        ((_DYNAMIC, "low"),),
        (
            _scenario(
                "/api/anonymous-before",
                registry_metrics=(0, _CAPTURE_LIMIT, _CAPTURE_LIMIT, _CAPTURE_LIMIT, 1),
            ),
            _scenario(
                "/api/anonymous-after",
                host_action="call-escaped:last",
                registry_metrics=(0, _CAPTURE_LIMIT, _CAPTURE_LIMIT, _CAPTURE_LIMIT, 1),
            ),
        ),
        ("/api/anonymous-before", "/api/anonymous-after"),
        cap_kind="root-anonymous",
        root_count=_CAPTURE_LIMIT,
    ),
    _Case(
        "root26-anonymous-first-4097-overflow",
        "root-cap-anonymous",
        _anonymous_root_cap_source(_CAPTURE_LIMIT + 1),
        ((_DYNAMIC, "low"),),
        (
            _scenario(
                "/api/anonymous-before",
                registry_metrics=(
                    0,
                    _CAPTURE_LIMIT + 1,
                    _CAPTURE_LIMIT + 1,
                    _CAPTURE_LIMIT + 1,
                    1,
                ),
            ),
            _scenario(
                "/api/anonymous-after",
                host_action="call-escaped:last",
                registry_metrics=(
                    0,
                    _CAPTURE_LIMIT + 1,
                    _CAPTURE_LIMIT + 1,
                    _CAPTURE_LIMIT + 1,
                    1,
                ),
            ),
        ),
        ("/api/anonymous-before", "/api/anonymous-after"),
        (_limit_event(),),
        cap_kind="root-anonymous",
        root_count=_CAPTURE_LIMIT + 1,
    ),
    _Case(
        "root27-combined-exact-4096",
        "root-cap-combined",
        _combined_root_cap_source(_CAPTURE_LIMIT),
        ((_DYNAMIC, "low"),),
        (
            _scenario(
                "/api/combined-before",
                registry_metrics=(2_048, 2_048, 2_048, _CAPTURE_LIMIT, 1),
            ),
            _scenario(
                "/api/combined-after",
                host_action="call-escaped:last",
                registry_metrics=(2_048, 2_048, 2_048, _CAPTURE_LIMIT, 1),
            ),
        ),
        ("/api/combined-before", "/api/combined-after"),
        cap_kind="root-combined",
        root_count=_CAPTURE_LIMIT,
    ),
    _Case(
        "root28-combined-first-4097-overflow",
        "root-cap-combined",
        _combined_root_cap_source(_CAPTURE_LIMIT + 1),
        ((_DYNAMIC, "low"),),
        (
            _scenario(
                "/api/combined-before",
                registry_metrics=(
                    2_048,
                    2_049,
                    2_049,
                    _CAPTURE_LIMIT + 1,
                    1,
                ),
            ),
            _scenario(
                "/api/combined-after",
                host_action="call-escaped:last",
                registry_metrics=(
                    2_048,
                    2_049,
                    2_049,
                    _CAPTURE_LIMIT + 1,
                    1,
                ),
            ),
        ),
        ("/api/combined-before", "/api/combined-after"),
        (_limit_event(),),
        cap_kind="root-combined",
        root_count=_CAPTURE_LIMIT + 1,
    ),
    _Case(
        "root29-combined-overflow-without-get",
        "root-cap-combined",
        _combined_root_cap_source(_CAPTURE_LIMIT + 1, observable_get=False),
        (("/api/combined-before", "high"),),
        (
            _scenario(
                "/api/combined-before",
                registry_metrics=(
                    2_048,
                    2_049,
                    2_049,
                    _CAPTURE_LIMIT + 1,
                    0,
                ),
            ),
        ),
        ("/api/combined-after", _DYNAMIC),
        cap_kind="root-no-get",
        root_count=_CAPTURE_LIMIT + 1,
    ),
    _Case(
        "root30-repeated-root-identity-dedup",
        "root-cap-dedup",
        _repeated_root_cap_source(_CAPTURE_LIMIT),
        ((_DYNAMIC, "low"),),
        (
            _scenario(
                "/api/repeated-before",
                registry_metrics=(1, _CAPTURE_LIMIT, 1, 1, 1),
            ),
            _scenario(
                "/api/repeated-after",
                host_action="call-escaped:last",
                registry_metrics=(1, _CAPTURE_LIMIT, 1, 1, 1),
            ),
        ),
        ("/api/repeated-before", "/api/repeated-after"),
        cap_kind="root-dedup",
        root_count=1,
    ),
    _Case(
        "root31-computed-captured-member-write",
        "root-wildcard",
        'const state={url:"/api/wild-before"},safe={url:"/api/wild-stable"};'
        'globalThis.mutate=()=>{state[globalThis.member]="/api/wild-after"};'
        "String(globalThis.box.x);fetch(safe.url);fetch(state.url)",
        ((_DYNAMIC, "low"), ("/api/wild-stable", "high")),
        (
            _scenario(
                "/api/wild-stable",
                "/api/wild-before",
                globals=(("member", "other"),),
            ),
            _scenario(
                "/api/wild-stable",
                "/api/wild-before",
                globals=(("member", "other"),),
                host_action="call:mutate",
            ),
            _scenario(
                "/api/wild-stable",
                "/api/wild-after",
                globals=(("member", "url"),),
                host_action="call:mutate",
            ),
        ),
        ("/api/wild-before", "/api/wild-after"),
    ),
    _Case(
        "root32-computed-captured-member-delete",
        "root-wildcard",
        'const state={url:"/api/wild-delete-before",other:1},'
        'safe={url:"/api/wild-delete-stable"};globalThis.mutate=()=>'
        "delete state[globalThis.member];String(globalThis.box.x);"
        'fetch(safe.url);fetch(state.url||"/api/wild-delete-after")',
        ((_DYNAMIC, "low"), ("/api/wild-delete-stable", "high")),
        (
            _scenario(
                "/api/wild-delete-stable",
                "/api/wild-delete-before",
                globals=(("member", "other"),),
            ),
            _scenario(
                "/api/wild-delete-stable",
                "/api/wild-delete-before",
                globals=(("member", "other"),),
                host_action="call:mutate",
            ),
            _scenario(
                "/api/wild-delete-stable",
                "/api/wild-delete-after",
                globals=(("member", "url"),),
                host_action="call:mutate",
            ),
        ),
        ("/api/wild-delete-before", "/api/wild-delete-after"),
    ),
    _Case(
        "root33-wrapper-calls-read-only-free",
        "root-control-additional",
        'const endpoint="/api/free-call-stable",reader=()=>endpoint;'
        "globalThis.mutate=()=>reader();String(globalThis.box.x);fetch(endpoint)",
        (("/api/free-call-stable", "high"),),
        (
            _scenario("/api/free-call-stable"),
            _scenario("/api/free-call-stable", host_action="call:mutate"),
        ),
        (_DYNAMIC,),
    ),
    _Case(
        "root34-nonmutating-array-slice",
        "root-control-additional",
        'const routes=["/api/nonmutating-stable"];globalThis.mutate=()=>routes.slice();'
        "String(globalThis.box.x);fetch(routes[0])",
        (("/api/nonmutating-stable", "high"),),
        (
            _scenario("/api/nonmutating-stable"),
            _scenario("/api/nonmutating-stable", host_action="call:mutate"),
        ),
        (_DYNAMIC,),
    ),
)


# Preserve every original source and runtime scenario. Ambient accessors and
# registration calls can replace the transport before the final lookup. The
# generator fixture also exceeds the current syntax-work capture budget, not
# merely an identifier count. Closed-host controls below isolate cell ownership.
_ORIGINAL_CASES = _CASES
_ORIGINAL_EVENTS: dict[str, tuple[tuple[str, int], ...]] = {
    'cell07': (
        ('ambient_property_read_unresolved', 0),
    ),
    'cell09': (
        ('lexical_capture_limit_exhausted', 4096),
        ('exposed_callable_capture_unresolved', 0),
    ),
    'root01': (
        ('ambient_property_write_unresolved', 0),
        ('escaped_callback_graph_unresolved', 0),
        ('ambient_property_read_unresolved', 0),
    ),
    'root02': (
        ('ambient_property_write_unresolved', 0),
        ('exposed_array_state_unresolved', 0),
        ('escaped_callback_graph_unresolved', 0),
        ('ambient_property_read_unresolved', 0),
    ),
    'root03': (
        ('ambient_property_write_unresolved', 0),
        ('ambient_property_read_unresolved', 0),
    ),
    'root04': (
        ('ambient_property_read_unresolved', 0),
    ),
    'root05': (
        ('ambient_property_write_unresolved', 0),
        ('scalar_write_value_unresolved', 0),
        ('escaped_callback_graph_unresolved', 0),
        ('ambient_property_read_unresolved', 0),
    ),
    'root06': (
        ('ambient_property_read_unresolved', 0),
    ),
    'root07': (
        ('scalar_write_value_unresolved', 0),
        ('ambient_property_read_unresolved', 0),
        ('escaped_callback_graph_unresolved', 0),
    ),
    'root08': (
        ('ambient_property_read_unresolved', 0),
        ('ambient_property_write_unresolved', 0),
        ('escaped_callback_graph_unresolved', 0),
        ('scalar_write_value_unresolved', 0),
    ),
    'root09': (
        ('ambient_property_write_unresolved', 0),
        ('scalar_write_value_unresolved', 0),
        ('escaped_callback_graph_unresolved', 0),
        ('ambient_property_read_unresolved', 0),
    ),
    'root10': (
        ('scalar_write_value_unresolved', 0),
        ('ambient_property_read_unresolved', 0),
    ),
    'root11': (
        ('scalar_write_value_unresolved', 0),
        ('ambient_property_read_unresolved', 0),
    ),
    'root12': (
        ('ambient_property_write_unresolved', 0),
        ('scalar_write_value_unresolved', 0),
        ('escaped_callback_graph_unresolved', 0),
        ('ambient_property_read_unresolved', 0),
    ),
    'root13': (
        ('ambient_property_write_unresolved', 0),
        ('scalar_write_value_unresolved', 0),
        ('escaped_callback_graph_unresolved', 0),
        ('ambient_property_read_unresolved', 0),
    ),
    'root14': (
        ('ambient_property_read_unresolved', 0),
        ('member_update_semantics_unresolved', 0),
        ('escaped_callback_graph_unresolved', 0),
        ('scalar_write_value_unresolved', 0),
    ),
    'root15': (
        ('ambient_property_write_unresolved', 0),
        ('scalar_write_value_unresolved', 0),
        ('ambient_property_read_unresolved', 0),
    ),
    'root16': (
        ('ambient_property_write_unresolved', 0),
        ('scalar_write_value_unresolved', 0),
        ('escaped_callback_graph_unresolved', 0),
        ('ambient_property_read_unresolved', 0),
    ),
    'root17': (
        ('ambient_property_write_unresolved', 0),
        ('scalar_write_value_unresolved', 0),
        ('escaped_callback_graph_unresolved', 0),
        ('ambient_property_read_unresolved', 0),
    ),
    'root18': (
        ('ambient_property_write_unresolved', 0),
        ('scalar_write_value_unresolved', 0),
        ('escaped_callback_graph_unresolved', 0),
        ('ambient_property_read_unresolved', 0),
    ),
    'root19': (
        ('ambient_property_write_unresolved', 0),
        ('scalar_write_value_unresolved', 0),
        ('escaped_callback_graph_unresolved', 0),
        ('ambient_property_read_unresolved', 0),
    ),
    'root20': (
        ('ambient_property_write_unresolved', 0),
        ('escaped_callback_graph_unresolved', 0),
        ('ambient_property_read_unresolved', 0),
        ('member_update_semantics_unresolved', 0),
    ),
    'root21': (
        ('ambient_property_write_unresolved', 0),
        ('escaped_callback_graph_unresolved', 0),
        ('ambient_property_read_unresolved', 0),
        ('implicit_retained_graph_unresolved', 0),
        ('partial_recovery_graph_budget_exhausted', 512),
    ),
    'root22': (
        ('ambient_property_write_unresolved', 0),
        ('exposed_array_state_unresolved', 0),
        ('escaped_callback_graph_unresolved', 0),
        ('ambient_property_read_unresolved', 0),
        ('implicit_retained_graph_unresolved', 0),
        ('partial_recovery_graph_budget_exhausted', 512),
    ),
    'root23': (
        ('ambient_property_read_unresolved', 0),
        ('escaped_callback_graph_unresolved', 0),
        ('scalar_write_value_unresolved', 0),
    ),
    'root24': (
        ('ambient_property_write_unresolved', 0),
        ('escaped_callback_graph_unresolved', 0),
        ('ambient_property_read_unresolved', 0),
    ),
    'root25': (
        ('ambient_property_read_unresolved', 0),
        ('escaped_callback_graph_unresolved', 0),
        ('scalar_write_value_unresolved', 0),
    ),
    'root26': (
        ('ambient_property_read_unresolved', 0),
        ('escaped_callback_graph_unresolved', 0),
        ('scalar_write_value_unresolved', 0),
    ),
    'root27': (
        ('ambient_property_write_unresolved', 0),
        ('scalar_write_value_unresolved', 0),
        ('escaped_callback_graph_unresolved', 0),
        ('provenance_budget_exhausted', 512),
    ),
    'root28': (
        ('ambient_property_write_unresolved', 0),
        ('scalar_write_value_unresolved', 0),
        ('escaped_callback_graph_unresolved', 0),
        ('provenance_budget_exhausted', 512),
    ),
    'root29': (
        ('ambient_property_write_unresolved', 0),
        ('scalar_write_value_unresolved', 0),
        ('escaped_callback_graph_unresolved', 0),
        ('provenance_budget_exhausted', 512),
    ),
    'root30': (
        ('ambient_property_write_unresolved', 0),
        ('scalar_write_value_unresolved', 0),
        ('escaped_callback_graph_unresolved', 0),
        ('ambient_property_read_unresolved', 0),
    ),
    'root31': (
        ('ambient_property_write_unresolved', 0),
        ('callable_summary_semantics_unresolved', 0),
        ('scalar_write_value_unresolved', 0),
        ('escaped_callback_graph_unresolved', 0),
        ('ambient_property_read_unresolved', 0),
        ('member_update_semantics_unresolved', 0),
    ),
    'root32': (
        ('ambient_property_write_unresolved', 0),
        ('escaped_callback_graph_unresolved', 0),
        ('ambient_property_read_unresolved', 0),
        ('implicit_retained_graph_unresolved', 0),
        ('partial_recovery_graph_budget_exhausted', 512),
    ),
    'root33': (
        ('ambient_property_write_unresolved', 0),
        ('escaped_callback_graph_unresolved', 0),
        ('ambient_property_read_unresolved', 0),
    ),
    'root34': (
        ('ambient_property_write_unresolved', 0),
        ('exposed_array_state_unresolved', 0),
        ('escaped_callback_graph_unresolved', 0),
        ('ambient_property_read_unresolved', 0),
    ),
}


def _event(reason: str, limit: int) -> dict[str, object]:
    return {
        "component": "endpoint_detector",
        "rule_id": "endpoint-detector",
        "phase": "http_provenance",
        "reason": reason,
        "partial_results": True,
        "limit": limit,
        "coverage_preserved": True,
    }


_CASES = tuple(
    replace(case, expected_endpoints=(), expected_events=tuple(
        _event(reason, limit) for reason, limit in _ORIGINAL_EVENTS[case.case_id.split("-")[0]]
    ))
    if case.case_id.split("-")[0] in _ORIGINAL_EVENTS else case
    for case in _ORIGINAL_CASES
)

_CAP_CASES = tuple(case for case in _CASES if case.cap_kind)
_SMALL_CASES = tuple(case for case in _CASES if not case.cap_kind)
_NON_EXTERNAL_IDS = frozenset(case.case_id for case in _CASES[:9])
_EXTERNAL_IDS = frozenset(case.case_id for case in _CASES[9:])
_CONTROL_ROOT_IDS = frozenset(
    {
        "root01-scalar-read-only",
        "root02-aggregate-read-only",
        "root04-literal-dead-publication",
        "root05-mutator-overwritten-read-only",
        "root06-configurable-delete",
        "root29-combined-overflow-without-get",
        "root33-wrapper-calls-read-only-free",
        "root34-nonmutating-array-slice",
    }
)
_DYNAMIC_ROOT_IDS = _EXTERNAL_IDS - _CONTROL_ROOT_IDS


def _canonical(value: object) -> str:
    return json.dumps(value, allow_nan=False, separators=(",", ":"), sort_keys=True)


def _scanner_snapshot(
    source: str,
    detector: EndpointDetector | None = None,
) -> _Snapshot:
    parsed = parse_js(source)
    assert parsed.success
    assert not parsed.partial
    assert parsed.ast is not None
    ir = build_ir(parsed.ast, "exact-cell-fixture.js", "exact-cell-fixture-hash")
    context = AnalysisContext(
        file_url="exact-cell-fixture.js",
        file_hash="exact-cell-fixture-hash",
        source_content=source,
    )
    findings = [
        finding
        for finding in authenticated((detector or EndpointDetector()).match(ir, context), context.source_content)
        if finding.value_type == "api_endpoint"
    ]
    rows: list[_EndpointRow] = []
    for finding in findings:
        contract = finding.metadata.get("request_contract")
        assert isinstance(contract, dict)
        assert contract.get("url") == finding.extracted_value
        assert contract.get("confidence") == finding.confidence.value
        rows.append((finding.extracted_value, finding.confidence.value))
    identities = [
        (finding.line, finding.column, finding.extracted_value, finding.confidence.value)
        for finding in findings
    ]
    assert len(identities) == len(set(identities))
    for finding in findings:
        sites = finding.metadata.get("call_sites", [(finding.line, finding.column)])
        assert (finding.line, finding.column) in sites

    raw_events = context.metadata.get("analysis_incomplete", [])
    assert isinstance(raw_events, list)
    assert all(isinstance(event, dict) for event in raw_events)
    return tuple(sorted(rows)), tuple(dict(event) for event in raw_events)


def _assert_events_are_bounded_and_private(
    case_id: str,
    source: str,
    events: tuple[dict[str, object], ...],
) -> None:
    serialized = _canonical(events)
    assert len(serialized.encode("utf-8")) < 2_048
    assert all(len(_canonical(event).encode("utf-8")) < 256 for event in events)
    assert case_id not in serialized
    assert source not in serialized
    assert "/api/" not in serialized
    assert "exact-cell-fixture" not in serialized


_NODE_DRIVER = r"""
const crypto = require("node:crypto");
const fs = require("node:fs");
const vm = require("node:vm");
const payload = JSON.parse(fs.readFileSync(0, "utf8"));

function resolvePath(root, path) {
  let owner = root;
  const parts = path.split(".");
  for (let index = 0; index < parts.length - 1; index += 1) {
    if (owner === null || owner === undefined) return [null, undefined];
    owner = owner[parts[index]];
  }
  if (owner === null || owner === undefined) return [null, undefined];
  return [owner, owner[parts[parts.length - 1]]];
}

function applyHostAction(sandbox, scenario, escaped) {
  if (!scenario.host_action) return;
  const separator = scenario.host_action.indexOf(":");
  const kind = scenario.host_action.slice(0, separator);
  const path = scenario.host_action.slice(separator + 1);
  const [owner, value] = resolvePath(sandbox, path);
  if (kind === "call" && typeof value === "function") {
    Reflect.apply(value, owner, []);
  } else if (kind === "set" && owner !== null) {
    owner[path.split(".").at(-1)] = scenario.host_value;
  } else if (kind === "call-escaped" && path === "last") {
    const callback = escaped.at(-1);
    if (typeof callback === "function") Reflect.apply(callback, undefined, []);
  } else if (kind === "return-set" && typeof value === "function") {
    const returned = Reflect.apply(value, owner, []);
    if (returned !== null && typeof returned === "object") {
      returned[scenario.host_member] = scenario.host_value;
    }
  }
}

const traces = [];
for (const scenario of payload.scenarios) {
  const requests = [];
  const escaped = [];
  let observableGets = 0;
  const sandbox = {
    fetch: value => {
      requests.push(String(value));
      return Promise.resolve();
    },
    run: callback => {
      escaped.push(callback);
      if (payload.replaceTransport) sandbox.fetch = () => undefined;
    },
  };
  for (const [name, value] of Object.entries(scenario.globals)) {
    sandbox[name] = value;
  }
  const box = {};
  Object.defineProperty(box, "x", {
    configurable: true,
    get() {
      observableGets += 1;
      if (payload.replaceTransport) sandbox.fetch = () => undefined;
      applyHostAction(sandbox, scenario, escaped);
      if (scenario.box_throws) throw new TypeError("host get");
      return true;
    },
  });
  sandbox.box = box;
  if (payload.replaceTransport && Object.hasOwn(sandbox, "flag")) {
    const flag = sandbox.flag;
    Object.defineProperty(sandbox, "flag", {get() {
      sandbox.fetch = () => undefined;
      return flag;
    }});
  }
  sandbox.globalThis = sandbox;
  sandbox.window = sandbox;
  sandbox.self = sandbox;
  let throwName = null;
  try {
    vm.runInNewContext(payload.source, sandbox, {filename: "fixture.js", timeout: 2000});
  } catch (error) {
    throwName = error && typeof error.name === "string" ? error.name : "Error";
  }
  let registry = null;
  if (scenario.observe_registry) {
    const keyedNames = Object.keys(sandbox).filter(name => /^r\d+$/.test(name));
    const keyedValues = keyedNames.map(name => {
      const descriptor = Object.getOwnPropertyDescriptor(sandbox, name);
      return descriptor && descriptor.value;
    });
    const keyedFunctions = new Set(keyedValues.filter(value => typeof value === "function"));
    const anonymousFunctions = escaped.filter(value => typeof value === "function");
    const anonymousUnique = new Set(anonymousFunctions);
    let unkeyedAnonymous = 0;
    for (const callback of anonymousUnique) {
      if (!keyedFunctions.has(callback)) unkeyedAnonymous += 1;
    }
    registry = [
      keyedNames.length,
      escaped.length,
      anonymousUnique.size,
      keyedNames.length + unkeyedAnonymous,
      observableGets,
    ];
  }
  traces.push([requests, throwName, registry]);
}
const canonical = JSON.stringify(traces);
process.stdout.write(crypto.createHash("sha256").update(canonical).digest("hex").toUpperCase() + "\n");
"""


def _expected_runtime_digest(scenarios: tuple[_Scenario, ...]) -> str:
    canonical = json.dumps(
        [
            [
                list(scenario.requests),
                scenario.throw_name,
                list(scenario.registry_metrics) if scenario.registry_metrics is not None else None,
            ]
            for scenario in scenarios
        ],
        allow_nan=False,
        separators=(",", ":"),
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest().upper()


def _node_runtime_digest(
    source: str, scenarios: tuple[_Scenario, ...], *, replace_transport: bool = False,
) -> str:
    payload = {
        "source": source,
        "replaceTransport": replace_transport,
        "scenarios": [
            {
                "globals": dict(scenario.globals),
                "host_action": scenario.host_action,
                "host_value": scenario.host_value,
                "host_member": scenario.host_member,
                "box_throws": scenario.box_throws,
                "observe_registry": scenario.registry_metrics is not None,
            }
            for scenario in scenarios
        ],
    }
    completed = subprocess.run(
        ["node", "-e", _NODE_DRIVER],
        input=json.dumps(payload, allow_nan=False, separators=(",", ":")),
        capture_output=True,
        text=True,
        check=False,
        timeout=_NODE_TIMEOUT_SECONDS,
    )
    if completed.returncode != 0 or completed.stderr:
        raise AssertionError("node_runtime_failed")
    if source in str(completed.args) or source in completed.stdout or source in completed.stderr:
        raise AssertionError("node_runtime_source_disclosure")
    if not re.fullmatch(r"[0-9A-F]{64}\n", completed.stdout):
        raise AssertionError("node_runtime_output_contract")
    return completed.stdout.rstrip("\n")


def _expected_snapshot(case: _Case) -> _Snapshot:
    return tuple(sorted(case.expected_endpoints)), case.expected_events


def _snapshot_digest(snapshot: _Snapshot) -> str:
    rows, events = snapshot
    payload = {
        "events": [dict(event) for event in events],
        "rows": [list(row) for row in rows],
    }
    return hashlib.sha256(_canonical(payload).encode("utf-8")).hexdigest().upper()


_SCANNER_WORKER = r"""
import hashlib
import json
import sys

from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.detectors.endpoints import EndpointDetector
from tests.fixtures.wpa_lane_support import authenticated

payload = json.loads(sys.stdin.read())
detector = EndpointDetector()
observations = []
for item in payload["items"]:
    source = item["source"]
    parsed = parse_js(source)
    if not parsed.success or parsed.partial or parsed.ast is None:
        raise SystemExit(2)
    ir = build_ir(parsed.ast, "exact-cell-fixture.js", "exact-cell-fixture-hash")
    context = AnalysisContext(
        file_url="exact-cell-fixture.js",
        file_hash="exact-cell-fixture-hash",
        source_content=source,
    )
    # Rows published under the external-code assumption are checked against their
    # contract and their pinned record, then left out of the authenticated snapshot.
    findings = [
        finding
        for finding in authenticated(detector.match(ir, context), source)
        if finding.value_type == "api_endpoint"
    ]
    rows = []
    for finding in findings:
        contract = finding.metadata.get("request_contract")
        if (
            not isinstance(contract, dict)
            or contract.get("url") != finding.extracted_value
            or contract.get("confidence") != finding.confidence.value
        ):
            raise SystemExit(4)
        rows.append((finding.extracted_value, finding.confidence.value))
    rows.sort()
    if len(rows) != len(set(rows)):
        raise SystemExit(5)
    events = context.metadata.get("analysis_incomplete", [])
    if not isinstance(events, list) or not all(isinstance(event, dict) for event in events):
        raise SystemExit(3)
    event_text = json.dumps(events, allow_nan=False, separators=(",", ":"), sort_keys=True)
    private = len(event_text.encode("utf-8")) < 2048 and all(
        len(json.dumps(event, separators=(",", ":")).encode("utf-8")) < 256
        for event in events
    ) and all(
        forbidden not in event_text for forbidden in item["forbidden"]
    )
    canonical = json.dumps(
        {"events": events, "rows": rows},
        allow_nan=False,
        separators=(",", ":"),
        sort_keys=True,
    )
    observations.append(
        [hashlib.sha256(canonical.encode("utf-8")).hexdigest().upper(), private]
    )
sys.stdout.write(json.dumps(observations, separators=(",", ":")))
"""


def _worker_item(case: _Case) -> tuple[str, tuple[str, ...]]:
    return case.source, (case.case_id, case.source, "/api/", "exact-cell-fixture")


def _bounded_scanner_observations(
    items: tuple[tuple[str, tuple[str, ...]], ...],
) -> tuple[_WorkerObservation, ...]:
    payload = {
        "items": [{"source": source, "forbidden": list(forbidden)} for source, forbidden in items]
    }
    process = subprocess.Popen(
        [sys.executable, "-B", "-c", _SCANNER_WORKER],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        try:
            stdout, stderr = process.communicate(
                input=json.dumps(payload, allow_nan=False, separators=(",", ":")),
                timeout=_SCANNER_TIMEOUT_SECONDS,
            )
        except subprocess.TimeoutExpired as error:
            process.kill()
            process.communicate()
            raise AssertionError("scanner_worker_timeout") from error
    finally:
        if process.poll() is None:
            process.kill()
            process.wait()
    reaped = process.poll() is not None
    if process.returncode != 0 or stderr:
        raise AssertionError("scanner_worker_failed")
    if len(stdout.encode("utf-8")) > 256 * max(1, len(items)):
        raise AssertionError("scanner_worker_output_too_large")
    for source, forbidden in items:
        if source in stdout or source in stderr:
            raise AssertionError("scanner_worker_source_disclosure")
        if any(value in stdout or value in stderr for value in forbidden):
            raise AssertionError("scanner_worker_value_disclosure")
    decoded = json.loads(stdout)
    if not isinstance(decoded, list) or len(decoded) != len(items):
        raise AssertionError("scanner_worker_output_contract")
    observations: list[_WorkerObservation] = []
    for item in decoded:
        if (
            not isinstance(item, list)
            or len(item) != 2
            or not isinstance(item[0], str)
            or not isinstance(item[1], bool)
            or not re.fullmatch(r"[0-9A-F]{64}", item[0])
        ):
            raise AssertionError("scanner_worker_output_contract")
        observations.append(_WorkerObservation(item[0], item[1], reaped))
    return tuple(observations)


@cache
def _baseline_cap_observations() -> tuple[_WorkerObservation, ...]:
    return _bounded_scanner_observations(tuple(_worker_item(case) for case in _CAP_CASES))


def _cap_observation(case: _Case) -> _WorkerObservation:
    index = _CAP_CASES.index(case)
    return _baseline_cap_observations()[index]


@pytest.mark.parametrize("case", [pytest.param(case, id=case.case_id) for case in _CASES])
def test_exact_cell_node_authority(case: _Case) -> None:
    assert _node_runtime_digest(case.source, case.scenarios) == _expected_runtime_digest(
        case.scenarios
    )


@pytest.mark.parametrize("case", [pytest.param(case, id=case.case_id) for case in _CASES])
def test_exact_cell_public_scanner_contract(case: _Case) -> None:
    if case.cap_kind:
        observation = _cap_observation(case)
        assert observation.events_are_private
        assert observation.reaped
        assert observation.digest == _snapshot_digest(_expected_snapshot(case))
        return

    endpoints, events = _scanner_snapshot(case.source)
    _assert_events_are_bounded_and_private(case.case_id, case.source, events)
    for forbidden in case.forbidden_endpoints:
        assert all(value != forbidden for value, _confidence in endpoints)
    assert events == case.expected_events
    assert endpoints == tuple(sorted(case.expected_endpoints))


def test_exact_cell_manifest_is_complete_and_nonduplicative() -> None:
    assert endpoints_module._MAX_FLOW_INDEXED_STATE_ENTRIES == _CAPTURE_LIMIT
    assert len(_CASES) == 43
    assert len(_SMALL_CASES) == 34
    assert len(_CAP_CASES) == 9
    assert len(_NON_EXTERNAL_IDS) == 9
    assert len(_EXTERNAL_IDS) == 34
    assert len(_CONTROL_ROOT_IDS) == 8
    assert len(_DYNAMIC_ROOT_IDS) == 26
    assert Counter(case.family for case in _CASES) == {
        "putvalue": 5,
        "capture": 2,
        "generator": 2,
        "root-control": 5,
        "root-direct": 3,
        "root-writer": 4,
        "root-get": 3,
        "root-cap": 2,
        "root-key-lifecycle": 2,
        "root-effect": 5,
        "root-cap-anonymous": 2,
        "root-cap-combined": 3,
        "root-cap-dedup": 1,
        "root-wildcard": 2,
        "root-control-additional": 2,
    }
    assert len({case.case_id for case in _CASES}) == len(_CASES)
    assert len({case.source for case in _CASES}) == len(_CASES)
    assert all(case.case_id.isascii() and case.source.isascii() for case in _CASES)
    assert all("\r" not in case.source and case.scenarios for case in _CASES)
    assert all(len(case.source.encode("utf-8")) <= 512 for case in _SMALL_CASES)
    assert all(
        any(not scenario.host_action for scenario in case.scenarios)
        and any(scenario.host_action for scenario in case.scenarios)
        for case in _CASES[9:]
        if case.case_id != "root29-combined-overflow-without-get"
    )
    no_get_case = next(
        case for case in _CASES if case.case_id == "root29-combined-overflow-without-get"
    )
    assert all(not scenario.host_action for scenario in no_get_case.scenarios)
    assert all(
        sum(row == (_DYNAMIC, "low") for row in case.expected_endpoints) == 1
        and all(row == (_DYNAMIC, "low") or row[1] == "high" for row in case.expected_endpoints)
        for case in _ORIGINAL_CASES[9:]
        if case.case_id in _DYNAMIC_ROOT_IDS
    )
    assert all(
        all(row[0] != _DYNAMIC and row[1] == "high" for row in case.expected_endpoints)
        for case in _ORIGINAL_CASES[9:]
        if case.case_id in _CONTROL_ROOT_IDS
    )
    assert all(not case.expected_endpoints and case.expected_events for case in _CASES[9:])
    assert all(
        marker not in case.source
        for marker in ("module.exports", "register(", "eval(")
        for case in _CASES
    )


def test_exact_cell_repeat_reverse_and_fresh_determinism() -> None:
    detector = EndpointDetector()
    forward = {case.case_id: _scanner_snapshot(case.source, detector) for case in _SMALL_CASES}
    repeated = {case.case_id: _scanner_snapshot(case.source, detector) for case in _SMALL_CASES}
    reverse = {
        case.case_id: _scanner_snapshot(case.source, detector) for case in reversed(_SMALL_CASES)
    }
    fresh = {case.case_id: _scanner_snapshot(case.source) for case in _SMALL_CASES}
    assert repeated == forward
    assert reverse == forward
    assert fresh == forward

    cap_items = tuple(_worker_item(case) for case in _CAP_CASES)
    first = _baseline_cap_observations()
    repeated_caps = _bounded_scanner_observations(cap_items)
    reverse_run = _bounded_scanner_observations(tuple(reversed(cap_items)))
    reverse_caps = tuple(reversed(reverse_run))
    assert first == _baseline_cap_observations()
    assert repeated_caps == first
    assert reverse_caps == first
    assert all(
        observation.events_are_private and observation.reaped
        for observation in (*first, *repeated_caps, *reverse_run)
    )


def _iter_nodes(node: Any) -> list[dict[str, Any]]:
    found: list[dict[str, Any]] = []
    pending: list[Any] = [node]
    while pending:
        current = pending.pop()
        if isinstance(current, dict):
            found.append(current)
            pending.extend(current.values())
        elif isinstance(current, list):
            pending.extend(current)
    return found


def test_exact_cell_cap_cardinality_and_event_contract() -> None:
    generator_case = next(case for case in _CAP_CASES if case.cap_kind == "generator")
    parsed = parse_js(generator_case.source)
    assert parsed.success and not parsed.partial and parsed.ast is not None
    candidates = [
        node
        for node in _iter_nodes(parsed.ast)
        if node.get("type") == "FunctionExpression" and node.get("generator") is True
    ]
    assert len(candidates) == 1
    detector = EndpointDetector()
    assert (
        sum(1 for _identifier in detector._flow_referenced_identifiers(candidates[0]))
        == _CAPTURE_LIMIT
    )

    root_cases = tuple(case for case in _CAP_CASES if case.cap_kind == "root")
    assert [case.root_count for case in root_cases] == [_CAPTURE_LIMIT, _CAPTURE_LIMIT + 1]
    for case in root_cases:
        assignments = re.findall(r"globalThis\.r(\d+)=c[xy];", case.source)
        assert len(assignments) == case.root_count
        assert assignments[0] == "0"
        assert assignments[-1] == str(case.root_count - 1)

    generated_root_cases = tuple(case for case in _CAP_CASES if case not in root_cases)
    generated_root_cases = tuple(
        case for case in generated_root_cases if case.cap_kind != "generator"
    )
    expected_arrow_counts = {
        "root25-anonymous-exact-4096": _CAPTURE_LIMIT,
        "root26-anonymous-first-4097-overflow": _CAPTURE_LIMIT + 1,
        "root27-combined-exact-4096": _CAPTURE_LIMIT,
        "root28-combined-first-4097-overflow": _CAPTURE_LIMIT + 1,
        "root29-combined-overflow-without-get": _CAPTURE_LIMIT + 1,
        "root30-repeated-root-identity-dedup": 1,
    }
    expected_run_counts = {
        "root25-anonymous-exact-4096": _CAPTURE_LIMIT,
        "root26-anonymous-first-4097-overflow": _CAPTURE_LIMIT + 1,
        "root27-combined-exact-4096": _CAPTURE_LIMIT // 2,
        "root28-combined-first-4097-overflow": _CAPTURE_LIMIT // 2 + 1,
        "root29-combined-overflow-without-get": _CAPTURE_LIMIT // 2 + 1,
        "root30-repeated-root-identity-dedup": _CAPTURE_LIMIT,
    }
    assert {case.case_id for case in generated_root_cases} == set(expected_arrow_counts)
    for case in generated_root_cases:
        parsed_case = parse_js(case.source)
        assert parsed_case.success and not parsed_case.partial and parsed_case.ast is not None
        ranges: list[tuple[int, int]] = []
        for node in _iter_nodes(parsed_case.ast):
            if node.get("type") != "ArrowFunctionExpression":
                continue
            raw_range = node.get("range")
            assert (
                isinstance(raw_range, list)
                and len(raw_range) == 2
                and all(isinstance(value, int) for value in raw_range)
            )
            ranges.append((raw_range[0], raw_range[1]))
        assert len(ranges) == expected_arrow_counts[case.case_id]
        assert len(ranges) == len(set(ranges))
        assert (
            len(re.findall(r"globalThis\.run\(", case.source)) == expected_run_counts[case.case_id]
        )

    combined_cases = tuple(
        case for case in generated_root_cases if case.cap_kind in {"root-combined", "root-no-get"}
    )
    assert len(combined_cases) == 3
    for case in combined_cases:
        assignments = re.findall(r"globalThis\.r(\d+)=\(\)=>x=1;", case.source)
        assert assignments == [str(index) for index in range(_CAPTURE_LIMIT // 2)]
    assert all(
        case.source.count("String(globalThis.box.x);") == 1
        for case in generated_root_cases
        if case.cap_kind != "root-no-get"
    )
    no_get_case = next(case for case in generated_root_cases if case.cap_kind == "root-no-get")
    overflow_combined = next(
        case
        for case in generated_root_cases
        if case.case_id == "root28-combined-first-4097-overflow"
    )
    assert no_get_case.source.count("String(globalThis.box.x);") == 0
    assert overflow_combined.source.replace("String(globalThis.box.x);", "") == no_get_case.source

    assert [len(case.source.encode("utf-8")) for case in _CAP_CASES] == [
        45_193,
        80_944,
        80_964,
        98_392,
        98_416,
        99_328,
        99_352,
        99_327,
        77_940,
    ]

    exact_root, overflow_root = root_cases
    # Unknown setters invalidate native acquisition before these source-level
    # root counts become an admitted registry. Do not invent a 4096 cap event.
    assert exact_root.expected_events == overflow_root.expected_events
    assert all(_limit_event() not in case.expected_events for case in _CAP_CASES)
    budget_cases = {
        case.case_id for case in _CAP_CASES
        if _event("provenance_budget_exhausted", 512) in case.expected_events
    }
    assert budget_cases == {
        "root27-combined-exact-4096", "root28-combined-first-4097-overflow",
        "root29-combined-overflow-without-get",
    }
    repeated_case = next(case for case in generated_root_cases if case.cap_kind == "root-dedup")
    assert repeated_case.root_count == 1
    assert all(not case.expected_endpoints for case in _CAP_CASES)
    serialized = _canonical(overflow_root.expected_events)
    assert len(serialized.encode("utf-8")) < 2_048
    assert "/api/" not in serialized
    assert "root" not in serialized
    assert all(
        observation.events_are_private and observation.reaped
        for observation in _baseline_cap_observations()
    )


def test_exact_cell_worker_output_is_private_bounded_and_reaped() -> None:
    selected = tuple(
        _worker_item(case)
        for case in _CASES
        if case.case_id in {"root14-computed-host-key", "root15-nested-self-cycle"}
    )
    first = _bounded_scanner_observations(selected)
    repeated = _bounded_scanner_observations(selected)
    assert repeated == first
    assert all(observation.events_are_private and observation.reaped for observation in first)
    assert all(
        observation.events_are_private and observation.reaped
        for observation in _baseline_cap_observations()
    )
