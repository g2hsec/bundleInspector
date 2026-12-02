"""Route dependency-fact composition, relevance, and rollback authority."""

from __future__ import annotations

import json
import re
import subprocess
from collections import Counter
from copy import deepcopy
from dataclasses import dataclass
from hashlib import sha256
from typing import Any, Literal, cast

import pytest

import bundleInspector.rules.detectors.routes as route_module
from bundleInspector.config import Config
from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.rules.base import AnalysisContext, RuleResult
from bundleInspector.rules.detectors.routes import RouteDetector
from bundleInspector.rules.engine import RuleEngine
from bundleInspector.storage.models import Finding
from tests.fixtures.wpa_lane_support import authenticated

_FILE_URL = "route-dependency-fact-composition-regressions.js"
_MANIFEST_DIGEST = "284B86C7EC9548334949F8D250D3EF31E97AECB9E09D18FC3921BCBF5147D450"
_FINDING_AUTHORITY_DIGEST = (
    "EC008CD1A20C69697E48D8EB2F5DADC0DF9A2AEF8D88DCD8F67B2CB516C9DA10"
)
_PUBLIC_WORK_CAP = 128
_PRIVATE_EVENT_KEYS = {
    "extracted_value",
    "matched_text",
    "payload",
    "raw_path",
    "source",
    "text",
    "value",
}
_ROUTE_LITERAL = re.compile(r'"(/[^"]*)"')
_VALUE_HASHES = {
    "/admin": "84a04c248965d239",
    "/home": "2cc974af6afc822c",
    "/x0": "9bdada0021f94dae",
}
_TRANSACTION_CACHE_NAMES = (
    "_catalog_visible_member_versions_cache",
    "_catalog_proxy_handler_properties_cache",
    "_catalog_accessor_execution_cache",
    "_catalog_accessor_dependency_facts_cache",
    "_catalog_assign_source_entries_cache",
    "_catalog_assign_dependency_facts_cache",
    "_catalog_object_setter_cache",
    "_catalog_define_properties_cache",
    "_catalog_define_properties_dependency_facts_cache",
)

_MANIFEST_NDJSON = r"""
{"case_id":"E1-assign-target-first","source":"let TARGET={Home:\"/h0\"};\nif(tf) TARGET={Home:\"/h1\"};\nlet X=\"/x0\";\nif(xf) X=\"/x1\";\nconst S={Admin:X};\nconst ROUTES=Object.assign(TARGET,S);","source_sha256":"7db71d2829278b938d5e084bfbf1b6302f8d1d16c8f91e7863fabd0c61206bca","node_false":{"Home":"/h0","Admin":"/x0"},"node_true":{"Home":"/h1","Admin":"/x1"},"expected_route_tuple":[],"expected_event_tuple":[["route_catalog_dynamic_mutation","TARGET","conditional_scalar_assignment",2,null,null]],"current_status":"FAIL"}
{"case_id":"E2-assign-source-first","source":"let X=\"/x0\";\nif(xf) X=\"/x1\";\nlet TARGET={Home:\"/h0\"};\nif(tf) TARGET={Home:\"/h1\"};\nconst S={Admin:X};\nconst ROUTES=Object.assign(TARGET,S);","source_sha256":"fe4aa9d9d7b31026b901d82ca635b294169696749722e1546ab8cb91a8096e67","node_false":{"Home":"/h0","Admin":"/x0"},"node_true":{"Home":"/h1","Admin":"/x1"},"expected_route_tuple":[],"expected_event_tuple":[["route_catalog_dynamic_mutation","TARGET","conditional_scalar_assignment",4,null,null]],"current_status":"FAIL"}
{"case_id":"E3-define-target-first","source":"let TARGET={Home:\"/h0\"};\nif(tf) TARGET={Home:\"/h1\"};\nlet X=\"/x0\";\nif(xf) X=\"/x1\";\nconst D={Admin:{value:X,enumerable:true}};\nconst ROUTES=Object.defineProperties(TARGET,D);","source_sha256":"11b7bddc9bc42775bed923ce8feeb963680928b1d7216bd6183233908b615cb8","node_false":{"Home":"/h0","Admin":"/x0"},"node_true":{"Home":"/h1","Admin":"/x1"},"expected_route_tuple":[],"expected_event_tuple":[["route_catalog_dynamic_mutation","TARGET","conditional_scalar_assignment",2,null,null]],"current_status":"FAIL"}
{"case_id":"E4-define-source-first","source":"let X=\"/x0\";\nif(xf) X=\"/x1\";\nlet TARGET={Home:\"/h0\"};\nif(tf) TARGET={Home:\"/h1\"};\nconst D={Admin:{value:X,enumerable:true}};\nconst ROUTES=Object.defineProperties(TARGET,D);","source_sha256":"f6da3c43c8c3c7deb1d2e91bb6c74c0032d5460693b8e5368a2617c31940ad03","node_false":{"Home":"/h0","Admin":"/x0"},"node_true":{"Home":"/h1","Admin":"/x1"},"expected_route_tuple":[],"expected_event_tuple":[["route_catalog_dynamic_mutation","TARGET","conditional_scalar_assignment",4,null,null]],"current_status":"FAIL"}
{"case_id":"A1-assign-null-target","source":"let X=\"/x0\";\nif(flag) X=\"/x1\";\nconst S={Admin:X};\nconst ROUTES=Object.assign(null,S);","source_sha256":"4f7c5d27d88651605a850aed7dea4ba3eff8f6f409180421ff67d4d04c4e3bb2","node_false":{"ok":false,"error":"TypeError"},"node_true":{"ok":false,"error":"TypeError"},"expected_route_tuple":[],"expected_event_tuple":[],"current_status":"FAIL"}
{"case_id":"A2-assign-frozen-target","source":"let X=\"/x0\";\nif(flag) X=\"/x1\";\nconst S={Admin:X};\nconst ROUTES=Object.assign(Object.freeze({Home:\"/home\"}),S);","source_sha256":"d95f632892e95367c0bbd6a7289eeaab0db45b84415b496dad97dcae29122974","node_false":{"ok":false,"error":"TypeError"},"node_true":{"ok":false,"error":"TypeError"},"expected_route_tuple":[],"expected_event_tuple":[],"current_status":"FAIL"}
{"case_id":"A3-define-null-target","source":"let X=\"/x0\";\nif(flag) X=\"/x1\";\nconst D={Admin:{value:X,enumerable:true}};\nconst ROUTES=Object.defineProperties(null,D);","source_sha256":"09f85a1c9baacc01f8eecaf69620a73a48d534cf67ca923b37699b97bcd1b8da","node_false":{"ok":false,"error":"TypeError"},"node_true":{"ok":false,"error":"TypeError"},"expected_route_tuple":[],"expected_event_tuple":[],"current_status":"FAIL"}
{"case_id":"A4-define-nonextensible-target","source":"let X=\"/x0\";\nif(flag) X=\"/x1\";\nconst D={Admin:{value:X,enumerable:true}};\nconst ROUTES=Object.defineProperties(Object.preventExtensions({}),D);","source_sha256":"a58bb7b163af0f87adf865fae81c30d5655a338723e8332e2828a5424da4cd79","node_false":{"ok":false,"error":"TypeError"},"node_true":{"ok":false,"error":"TypeError"},"expected_route_tuple":[],"expected_event_tuple":[],"current_status":"FAIL"}
{"case_id":"V1-assign-late-exact-overwrite","source":"let X=\"/x0\";\nif(flag) X=\"/x1\";\nconst A={value:X};\nconst ROUTES={Home:\"/home\",Admin:Object.assign({},A,{value:\"/admin\"}).value};","source_sha256":"7d867edb3fa861c7cb7533843728855684affb44048b248ad53bde28f0cce239","node_false":{"Home":"/home","Admin":"/admin"},"node_true":{"Home":"/home","Admin":"/admin"},"expected_route_tuple":[["/admin","Admin","ROUTES",4,59],["/home","Home","ROUTES",4,19]],"expected_event_tuple":[],"current_status":"FAIL"}
{"case_id":"V2-assign-exact-value-over-dynamic-noise","source":"let X=\"/x0\";\nif(flag) X=\"/x1\";\nconst A={noise:X,value:\"/admin\"};\nconst ROUTES={Home:\"/home\",Admin:Object.assign({},A).value};","source_sha256":"ac16aa01d00bee1257c39afc801150bc0efb64bf2f97e2a98cc111b04b53870a","node_false":{"Home":"/home","Admin":"/admin"},"node_true":{"Home":"/home","Admin":"/admin"},"expected_route_tuple":[["/admin","Admin","ROUTES",3,23],["/home","Home","ROUTES",4,19]],"expected_event_tuple":[],"current_status":"FAIL"}
{"case_id":"V3-optional-assign-late-exact-overwrite","source":"let X=\"/x0\";\nif(flag) X=\"/x1\";\nconst A={value:X};\nconst ROUTES={Home:\"/home\",Admin:Object.assign?.({},A,{value:\"/admin\"}).value};","source_sha256":"4613d342e84dc77c259b0ba99bb912201def4ffedd886d912cda442302fbf7eb","node_false":{"Home":"/home","Admin":"/admin"},"node_true":{"Home":"/home","Admin":"/admin"},"expected_route_tuple":[["/admin","Admin","ROUTES",4,61],["/home","Home","ROUTES",4,19]],"expected_event_tuple":[],"current_status":"FAIL"}
{"case_id":"V4-runtime-spread-before-final-exact","source":"let X=\"/x0\";\nif(flag) X=\"/x1\";\nconst A={Admin:X};\nconst runtimeSources=loadSources();\nconst ROUTES=Object.assign({},A,...runtimeSources,{Admin:\"/admin\",Home:\"/home\"});","source_sha256":"de473bfac73f148faa48d5323d36e765cd1aac7467099cfb9a2b6155be81b386","node_false":{"Admin":"/admin","Extra":"/extra","Home":"/home"},"node_true":{"Admin":"/admin","Extra":"/extra","Home":"/home"},"expected_route_tuple":[],"expected_event_tuple":[["route_catalog_dynamic_mutation","ROUTES","declaration_initializer",5,null,null]],"current_status":"FAIL"}
{"case_id":"W1-assign-report-work-parity","source":"const V=Object.assign({},{value:\"/admin\"}).value;","source_sha256":"4aea6ae05e8b89370ff78d0c2e32631fb88555cd91f4d77343c8e3a39733e642","node_false":"/admin","node_true":"/admin","expected_route_tuple":[],"expected_event_tuple":[],"current_status":"FAIL"}
{"case_id":"W2-define-report-work-parity","source":"const V=Object.defineProperties({},{value:{value:\"/admin\",enumerable:true}}).value;","source_sha256":"1a2f5cc5bb131a18d5d6424b70ae306c7ce3d2455b6e2630babbdf6389d629ae","node_false":"/admin","node_true":"/admin","expected_route_tuple":[],"expected_event_tuple":[],"current_status":"FAIL"}
{"case_id":"W3-assign-report-cap-parity","source":"const V=Object.assign({},{value:\"/admin\"}).value;","source_sha256":"4aea6ae05e8b89370ff78d0c2e32631fb88555cd91f4d77343c8e3a39733e642","node_false":"/admin","node_true":"/admin","expected_route_tuple":[],"expected_event_tuple":[],"current_status":"FAIL"}
{"case_id":"W4-define-report-cap-parity","source":"const V=Object.defineProperties({},{value:{value:\"/admin\",enumerable:true}}).value;","source_sha256":"1a2f5cc5bb131a18d5d6424b70ae306c7ce3d2455b6e2630babbdf6389d629ae","node_false":"/admin","node_true":"/admin","expected_route_tuple":[],"expected_event_tuple":[],"current_status":"FAIL"}
{"case_id":"R1-published-event-rollback","source":"const ROUTES={Home:\"/home\"};","source_sha256":"f9dd53176af67f1d5b25daf3923afffd2164f33741be1322adacdb32f892035c","node_false":{"Home":"/home"},"node_true":{"Home":"/home"},"expected_route_tuple":[],"expected_event_tuple":[["route_catalog_dynamic_mutation","GENUINE","conditional_scalar_assignment",9,null,null]],"current_status":"FAIL"}
{"case_id":"R2-exception-transaction-atomicity","source":"const ROUTES={};\nObject.assign(ROUTES,{Admin:\"/admin\"});","source_sha256":"d9fae05211806a4352d0e524823bbef4c69a41b013a16064f65ecc8b562e3292","node_false":{"Admin":"/admin"},"node_true":{"Admin":"/admin"},"expected_route_tuple":[],"expected_event_tuple":[],"current_status":"FAIL"}
{"case_id":"R3-nested-sidecar-restore","source":"const ROUTES={Home:\"/home\"};","source_sha256":"f9dd53176af67f1d5b25daf3923afffd2164f33741be1322adacdb32f892035c","node_false":{"Home":"/home"},"node_true":{"Home":"/home"},"expected_route_tuple":[],"expected_event_tuple":[],"current_status":"PASS"}
{"case_id":"T-AOD-E","source":"const X=\"/x0\";\nconst Source={Admin:({get value(){return Object.assign({},{value:Object.defineProperties({},{value:{value:X,enumerable:true}}).value}).value}}).value};\nconst ROUTES={Home:\"/home\"};\nObject.assign(ROUTES,Source);","source_sha256":"4e7b6aa65627897972d9340208e22e60d3e6c8b041b8a969688a071a946740b2","node_false":{"Home":"/home","Admin":"/x0"},"node_true":{"Home":"/home","Admin":"/x0"},"expected_route_tuple":[["/home","Home","ROUTES",3,19],["/x0","Admin","ROUTES",1,8]],"expected_event_tuple":[],"current_status":"FAIL"}
{"case_id":"T-AOD-D","source":"let X=\"/x0\";\nif(flag) X=\"/x1\";\nconst Source={Admin:({get value(){return Object.assign({},{value:Object.defineProperties({},{value:{value:X,enumerable:true}}).value}).value}}).value};\nconst ROUTES={Home:\"/home\"};\nObject.assign(ROUTES,Source);","source_sha256":"551c6157a62faeb001495e3d69741c7c126eefc6670857c80178f4152868698a","node_false":{"Home":"/home","Admin":"/x0"},"node_true":{"Home":"/home","Admin":"/x1"},"expected_route_tuple":[],"expected_event_tuple":[["route_catalog_dynamic_mutation","X","conditional_scalar_assignment",2,null,null]],"current_status":"FAIL"}
{"case_id":"T-AOD-S","source":"let X=\"/x0\";\nif(flag) X=\"/x1\";\nconst Source={Admin:({get value(){return Object.assign({},{value:Object.defineProperties({},{value:{value:X,enumerable:true}}).value}).value}}).value};\nconst Sink={Home:\"/home\"};\nObject.assign(Sink,Source);","source_sha256":"51716d6103514b0feb7ae83f53e99b96fb0f9f017196e7d6779e5e2fcdf1aec4","node_false":{"Home":"/home","Admin":"/x0"},"node_true":{"Home":"/home","Admin":"/x1"},"expected_route_tuple":[],"expected_event_tuple":[],"current_status":"PASS"}
{"case_id":"T-ADO-E","source":"const X=\"/x0\";\nconst Source={Admin:({get value(){return Object.defineProperties({},{value:{value:Object.assign({},{value:X}).value,enumerable:true}}).value}}).value};\nconst ROUTES={Home:\"/home\"};\nObject.assign(ROUTES,Source);","source_sha256":"e754804ff166a2fa132218ae1087673e43f4166ec2acbd9b54363356b3164bca","node_false":{"Home":"/home","Admin":"/x0"},"node_true":{"Home":"/home","Admin":"/x0"},"expected_route_tuple":[["/home","Home","ROUTES",3,19],["/x0","Admin","ROUTES",1,8]],"expected_event_tuple":[],"current_status":"FAIL"}
{"case_id":"T-ADO-D","source":"let X=\"/x0\";\nif(flag) X=\"/x1\";\nconst Source={Admin:({get value(){return Object.defineProperties({},{value:{value:Object.assign({},{value:X}).value,enumerable:true}}).value}}).value};\nconst ROUTES={Home:\"/home\"};\nObject.assign(ROUTES,Source);","source_sha256":"4ab555bb3085da577a083d984dc2bc0a82e180aed74e218d9e592c2b79686ed4","node_false":{"Home":"/home","Admin":"/x0"},"node_true":{"Home":"/home","Admin":"/x1"},"expected_route_tuple":[],"expected_event_tuple":[["route_catalog_dynamic_mutation","X","conditional_scalar_assignment",2,null,null]],"current_status":"FAIL"}
{"case_id":"T-ADO-S","source":"let X=\"/x0\";\nif(flag) X=\"/x1\";\nconst Source={Admin:({get value(){return Object.defineProperties({},{value:{value:Object.assign({},{value:X}).value,enumerable:true}}).value}}).value};\nconst Sink={Home:\"/home\"};\nObject.assign(Sink,Source);","source_sha256":"c3864960f33f487620e2f7ba165e21eb827286409c77c278e56459df8865bdce","node_false":{"Home":"/home","Admin":"/x0"},"node_true":{"Home":"/home","Admin":"/x1"},"expected_route_tuple":[],"expected_event_tuple":[],"current_status":"PASS"}
{"case_id":"T-OAD-E","source":"const X=\"/x0\";\nconst Source={Admin:Object.assign({},{value:({get value(){return Object.defineProperties({},{value:{value:X,enumerable:true}}).value}}).value}).value};\nconst ROUTES={Home:\"/home\"};\nObject.assign(ROUTES,Source);","source_sha256":"22b49d5ca9c11cdbb64b1634c4bc2f3a18cd95e7d2ff9ffec8ab570b20d025c1","node_false":{"Home":"/home","Admin":"/x0"},"node_true":{"Home":"/home","Admin":"/x0"},"expected_route_tuple":[["/home","Home","ROUTES",3,19],["/x0","Admin","ROUTES",1,8]],"expected_event_tuple":[],"current_status":"FAIL"}
{"case_id":"T-OAD-D","source":"let X=\"/x0\";\nif(flag) X=\"/x1\";\nconst Source={Admin:Object.assign({},{value:({get value(){return Object.defineProperties({},{value:{value:X,enumerable:true}}).value}}).value}).value};\nconst ROUTES={Home:\"/home\"};\nObject.assign(ROUTES,Source);","source_sha256":"20766770c4ff9d64ea7da0d073a03f4a0739d33b0c7bca5848ff337425da020c","node_false":{"Home":"/home","Admin":"/x0"},"node_true":{"Home":"/home","Admin":"/x1"},"expected_route_tuple":[],"expected_event_tuple":[["route_catalog_dynamic_mutation","X","conditional_scalar_assignment",2,null,null]],"current_status":"FAIL"}
{"case_id":"T-OAD-S","source":"let X=\"/x0\";\nif(flag) X=\"/x1\";\nconst Source={Admin:Object.assign({},{value:({get value(){return Object.defineProperties({},{value:{value:X,enumerable:true}}).value}}).value}).value};\nconst Sink={Home:\"/home\"};\nObject.assign(Sink,Source);","source_sha256":"431ac318c283c1fca4718241da0f5ce41dabecf60a1a6c5f1150afb834dd2a16","node_false":{"Home":"/home","Admin":"/x0"},"node_true":{"Home":"/home","Admin":"/x1"},"expected_route_tuple":[],"expected_event_tuple":[],"current_status":"PASS"}
{"case_id":"T-ODA-E","source":"const X=\"/x0\";\nconst Source={Admin:Object.assign({},{value:Object.defineProperties({},{value:{value:({get value(){return X}}).value,enumerable:true}}).value}).value};\nconst ROUTES={Home:\"/home\"};\nObject.assign(ROUTES,Source);","source_sha256":"d311530566510aa88497a63426793e7c91a893713d2494bece472d0381bb53f5","node_false":{"Home":"/home","Admin":"/x0"},"node_true":{"Home":"/home","Admin":"/x0"},"expected_route_tuple":[["/home","Home","ROUTES",3,19],["/x0","Admin","ROUTES",1,8]],"expected_event_tuple":[],"current_status":"FAIL"}
{"case_id":"T-ODA-D","source":"let X=\"/x0\";\nif(flag) X=\"/x1\";\nconst Source={Admin:Object.assign({},{value:Object.defineProperties({},{value:{value:({get value(){return X}}).value,enumerable:true}}).value}).value};\nconst ROUTES={Home:\"/home\"};\nObject.assign(ROUTES,Source);","source_sha256":"ff51a1d3eace79c13a9c0cca58706ba9ad38578d9e9fff6479d7e65f3876c4f2","node_false":{"Home":"/home","Admin":"/x0"},"node_true":{"Home":"/home","Admin":"/x1"},"expected_route_tuple":[],"expected_event_tuple":[["route_catalog_dynamic_mutation","X","conditional_scalar_assignment",2,null,null]],"current_status":"PASS"}
{"case_id":"T-ODA-S","source":"let X=\"/x0\";\nif(flag) X=\"/x1\";\nconst Source={Admin:Object.assign({},{value:Object.defineProperties({},{value:{value:({get value(){return X}}).value,enumerable:true}}).value}).value};\nconst Sink={Home:\"/home\"};\nObject.assign(Sink,Source);","source_sha256":"6eba2e1cd7b2742c80d47e46b18d5d11f4b749b9356702cd8df10d6bdc9453ef","node_false":{"Home":"/home","Admin":"/x0"},"node_true":{"Home":"/home","Admin":"/x1"},"expected_route_tuple":[],"expected_event_tuple":[],"current_status":"PASS"}
{"case_id":"T-DAO-E","source":"const X=\"/x0\";\nconst Source={Admin:Object.defineProperties({},{value:{value:({get value(){return Object.assign({},{value:X}).value}}).value,enumerable:true}}).value};\nconst ROUTES={Home:\"/home\"};\nObject.assign(ROUTES,Source);","source_sha256":"a7523b54306ae27970ef8a6ab18d8be11b3f43f46a4b6616aa11433d1994c3b0","node_false":{"Home":"/home","Admin":"/x0"},"node_true":{"Home":"/home","Admin":"/x0"},"expected_route_tuple":[["/home","Home","ROUTES",3,19],["/x0","Admin","ROUTES",1,8]],"expected_event_tuple":[],"current_status":"FAIL"}
{"case_id":"T-DAO-D","source":"let X=\"/x0\";\nif(flag) X=\"/x1\";\nconst Source={Admin:Object.defineProperties({},{value:{value:({get value(){return Object.assign({},{value:X}).value}}).value,enumerable:true}}).value};\nconst ROUTES={Home:\"/home\"};\nObject.assign(ROUTES,Source);","source_sha256":"df190676053e8b8e66a8d0c965d9c0c125e0fb3d1f3e40e581d63d7b0e09f5e5","node_false":{"Home":"/home","Admin":"/x0"},"node_true":{"Home":"/home","Admin":"/x1"},"expected_route_tuple":[],"expected_event_tuple":[["route_catalog_dynamic_mutation","X","conditional_scalar_assignment",2,null,null]],"current_status":"FAIL"}
{"case_id":"T-DAO-S","source":"let X=\"/x0\";\nif(flag) X=\"/x1\";\nconst Source={Admin:Object.defineProperties({},{value:{value:({get value(){return Object.assign({},{value:X}).value}}).value,enumerable:true}}).value};\nconst Sink={Home:\"/home\"};\nObject.assign(Sink,Source);","source_sha256":"eaee38744d94616b05235563b25109353f0702b6b4ad6a6d1fd7932d5f556234","node_false":{"Home":"/home","Admin":"/x0"},"node_true":{"Home":"/home","Admin":"/x1"},"expected_route_tuple":[],"expected_event_tuple":[],"current_status":"PASS"}
{"case_id":"T-DOA-E","source":"const X=\"/x0\";\nconst Source={Admin:Object.defineProperties({},{value:{value:Object.assign({},{value:({get value(){return X}}).value}).value,enumerable:true}}).value};\nconst ROUTES={Home:\"/home\"};\nObject.assign(ROUTES,Source);","source_sha256":"96ddc1601fb098e9ab7a1699536b0fbffe4f8d4c880650f98334e9381e34e1b9","node_false":{"Home":"/home","Admin":"/x0"},"node_true":{"Home":"/home","Admin":"/x0"},"expected_route_tuple":[["/home","Home","ROUTES",3,19],["/x0","Admin","ROUTES",1,8]],"expected_event_tuple":[],"current_status":"FAIL"}
{"case_id":"T-DOA-D","source":"let X=\"/x0\";\nif(flag) X=\"/x1\";\nconst Source={Admin:Object.defineProperties({},{value:{value:Object.assign({},{value:({get value(){return X}}).value}).value,enumerable:true}}).value};\nconst ROUTES={Home:\"/home\"};\nObject.assign(ROUTES,Source);","source_sha256":"8e9d5ceabad88927cb7ae7537d8d49786b8fa6217ee768facd35bf28ab4e3ec1","node_false":{"Home":"/home","Admin":"/x0"},"node_true":{"Home":"/home","Admin":"/x1"},"expected_route_tuple":[],"expected_event_tuple":[["route_catalog_dynamic_mutation","X","conditional_scalar_assignment",2,null,null]],"current_status":"FAIL"}
{"case_id":"T-DOA-S","source":"let X=\"/x0\";\nif(flag) X=\"/x1\";\nconst Source={Admin:Object.defineProperties({},{value:{value:Object.assign({},{value:({get value(){return X}}).value}).value,enumerable:true}}).value};\nconst Sink={Home:\"/home\"};\nObject.assign(Sink,Source);","source_sha256":"ceb59a04467df2eceb9ba1e0506af9c4301dc1c9fd930c55f9a8ae7063763bac","node_false":{"Home":"/home","Admin":"/x0"},"node_true":{"Home":"/home","Admin":"/x1"},"expected_route_tuple":[],"expected_event_tuple":[],"current_status":"PASS"}
{"case_id":"K1-source-identity-isolation","source":"const A={Admin:\"/a\"};\nconst B={Admin:\"/b\"};\nconst X=Object.assign({},A);\nconst Y=Object.assign({},B);","source_sha256":"7437f661538b76a374e392a5fb27f91744fc6b39b5073640e1281e056f6d5d4d","node_false":{"X":{"Admin":"/a"},"Y":{"Admin":"/b"}},"node_true":{"X":{"Admin":"/a"},"Y":{"Admin":"/b"}},"expected_route_tuple":[],"expected_event_tuple":[],"current_status":"PASS"}
{"case_id":"K2-lexical-order-isolation","source":"const A={Admin:\"/a\"};\nconst B={Admin:\"/b\"};\nconst X=Object.assign({},A);\nconst Y=Object.assign({},B);","source_sha256":"7437f661538b76a374e392a5fb27f91744fc6b39b5073640e1281e056f6d5d4d","node_false":{"X":{"Admin":"/a"},"Y":{"Admin":"/b"}},"node_true":{"X":{"Admin":"/a"},"Y":{"Admin":"/b"}},"expected_route_tuple":[],"expected_event_tuple":[],"current_status":"PASS"}
{"case_id":"K3-exact-provenance-hit","source":"const A={Admin:\"/a\"};\nconst B={Admin:\"/b\"};\nconst X=Object.assign({},A);\nconst Y=Object.assign({},B);","source_sha256":"7437f661538b76a374e392a5fb27f91744fc6b39b5073640e1281e056f6d5d4d","node_false":{"X":{"Admin":"/a"},"Y":{"Admin":"/b"}},"node_true":{"X":{"Admin":"/a"},"Y":{"Admin":"/b"}},"expected_route_tuple":[],"expected_event_tuple":[["route_catalog_dynamic_mutation","FOREIGN","conditional_scalar_assignment",99,null,null]],"current_status":"PASS"}
""".strip()


@dataclass(frozen=True, slots=True)
class _Case:
    case_id: str
    source: str
    source_sha256: str
    node_false: object
    node_true: object
    expected_routes: tuple[tuple[str, str, str, int, int], ...]
    expected_events: tuple[tuple[object, ...], ...]
    current_status: Literal["PASS", "FAIL"]
    selector: Literal["ROUTES", "Sink", "V", "XY"]


@dataclass(frozen=True, slots=True)
class _AnalysisSnapshot:
    findings: tuple[str, ...]
    routes: tuple[tuple[str, str, str, int, int], ...]
    events: tuple[tuple[object, ...], ...]
    work: int


@dataclass(frozen=True, slots=True)
class _WorkObservation:
    exact: bool
    work: int
    facts: tuple[tuple[str, str, int], ...]
    events: tuple[tuple[object, ...], ...]
    reported: frozenset[str]
    budget_failed_states: frozenset[int]
    candidate_work: tuple[tuple[int, int], ...]
    candidate_transactions: tuple[int, ...]
    pending_state: object | None
    active_state: object | None
    dependency_replay: bool
    restage_without_work: bool
    restage_work: int


def _selector(case_id: str) -> Literal["ROUTES", "Sink", "V", "XY"]:
    if case_id.startswith("W"):
        return "V"
    if case_id.startswith("K"):
        return "XY"
    if case_id.endswith("-S"):
        return "Sink"
    return "ROUTES"


def _load_cases() -> tuple[_Case, ...]:
    cases: list[_Case] = []
    for line in _MANIFEST_NDJSON.splitlines():
        row = cast(dict[str, Any], json.loads(line))
        cases.append(
            _Case(
                case_id=cast(str, row["case_id"]),
                source=cast(str, row["source"]),
                source_sha256=cast(str, row["source_sha256"]),
                node_false=row["node_false"],
                node_true=row["node_true"],
                expected_routes=tuple(
                    cast(tuple[str, str, str, int, int], tuple(route))
                    for route in row["expected_route_tuple"]
                ),
                expected_events=tuple(tuple(event) for event in row["expected_event_tuple"]),
                current_status=cast(Literal["PASS", "FAIL"], row["current_status"]),
                selector=_selector(cast(str, row["case_id"])),
            )
        )
    return tuple(cases)


_CASES = _load_cases()
_PUBLIC_CASES = tuple(case for case in _CASES if case.case_id.startswith(("E", "A", "V", "T")))
_WORK_CASES = tuple(case for case in _CASES if case.case_id.startswith("W"))
_ROLLBACK_CASES = tuple(case for case in _CASES if case.case_id.startswith("R"))
_KEY_CASES = tuple(case for case in _CASES if case.case_id.startswith("K"))


def _parse_complete(source: str) -> dict[str, Any]:
    parsed = parse_js(source)
    assert parsed.success
    assert not parsed.partial
    assert parsed.ast is not None
    assert not parsed.ast.get("partial")
    assert not parsed.ast.get("regex_fallback")
    return cast(dict[str, Any], parsed.ast)


def _walk_ast(root: object) -> tuple[dict[str, Any], ...]:
    nodes: list[dict[str, Any]] = []
    pending = [root]
    while pending:
        current = pending.pop()
        if isinstance(current, dict):
            nodes.append(current)
            pending.extend(current.values())
        elif isinstance(current, list):
            pending.extend(current)
    return tuple(nodes)


def _initializer(ast: dict[str, Any], name: str) -> dict[str, Any]:
    matches: list[dict[str, Any]] = []
    for node in _walk_ast(ast):
        if node.get("type") != "VariableDeclarator":
            continue
        identifier = node.get("id")
        initializer = node.get("init")
        if (
            isinstance(identifier, dict)
            and identifier.get("name") == name
            and isinstance(initializer, dict)
        ):
            matches.append(initializer)
    assert len(matches) == 1
    return matches[0]


def _analysis_events(context: AnalysisContext) -> tuple[dict[str, object], ...]:
    raw_events = context.metadata.get("analysis_incomplete", [])
    assert isinstance(raw_events, list)
    events: list[dict[str, object]] = []
    for raw_event in raw_events:
        assert isinstance(raw_event, dict)
        assert all(isinstance(key, str) for key in raw_event)
        events.append(dict(raw_event))
    return tuple(events)


def _event_tuple(event: dict[str, object]) -> tuple[object, ...]:
    reason = event.get("reason")
    assert event.get("component") == "route_detector"
    assert event.get("partial_results") is True
    if reason == "route_catalog_dynamic_mutation":
        assert set(event) == {
            "component",
            "reason",
            "partial_results",
            "declaration_name",
            "mutation_kind",
            "line",
        }
    elif reason == "route_static_resolution_budget_exhausted":
        assert set(event) == {
            "component",
            "reason",
            "partial_results",
            "work",
            "max_work",
        }
    else:
        pytest.fail(f"unexpected analysis_incomplete reason: {reason!r}")
    return (
        reason,
        event.get("declaration_name"),
        event.get("mutation_kind"),
        event.get("line"),
        event.get("work"),
        event.get("max_work"),
    )


def _event_tuples(events: tuple[dict[str, object], ...]) -> tuple[tuple[object, ...], ...]:
    return tuple(_event_tuple(event) for event in events)


def _nested_keys(value: object) -> set[str]:
    if isinstance(value, dict):
        mapping_keys = {str(key) for key in value}
        for child in value.values():
            mapping_keys.update(_nested_keys(child))
        return mapping_keys
    if isinstance(value, (list, tuple)):
        sequence_keys: set[str] = set()
        for child in value:
            sequence_keys.update(_nested_keys(child))
        return sequence_keys
    return set()


def _assert_raw_free(value: object, source: str) -> None:
    assert _nested_keys(value) & _PRIVATE_EVENT_KEYS == set()
    serialized = json.dumps(
        value,
        allow_nan=False,
        separators=(",", ":"),
        sort_keys=True,
    )
    # 192 bytes for the event itself, plus the additive completeness key of an
    # endpoint provenance abstention.
    assert len(serialized.encode("utf-8")) <= 192 + len(',"coverage_preserved":true')
    assert source not in serialized
    for route_literal in _ROUTE_LITERAL.findall(source):
        assert route_literal not in serialized


def _validated_event_tuples(
    context: AnalysisContext,
    source: str,
    *,
    expected_http_reasons: tuple[str, ...] = (),
) -> tuple[tuple[object, ...], ...]:
    events = _analysis_events(context)
    for event in events:
        _assert_raw_free(event, source)
    http_events = tuple(event for event in events if event.get("component") == "endpoint_detector")
    assert http_events == tuple(
        {
            "component": "endpoint_detector", "rule_id": "endpoint-detector",
            "phase": "http_provenance", "reason": reason,
            "partial_results": True, "limit": 0,
            "coverage_preserved": True,
        }
        for reason in expected_http_reasons
    )
    return _event_tuples(tuple(event for event in events if event.get("component") != "endpoint_detector"))


def _canonical_json(value: object) -> str:
    return json.dumps(
        value,
        allow_nan=False,
        separators=(",", ":"),
        sort_keys=True,
    )


def _canonical_finding(finding: Finding) -> str:
    return _canonical_json(finding.model_dump(mode="json", exclude={"created_at", "id"}))


def _expected_finding_payload(
    case: _Case,
    route: tuple[str, str, str, int, int],
) -> dict[str, object]:
    path, member_name, declaration_name, line, column = route
    sensitive = path == "/admin"
    tags = ["route", "client-route", "static-catalog", "route_catalog"]
    if sensitive:
        tags.extend(("sensitive-route", "sensitive"))
    return {
        "category": "endpoint",
        "cluster_id": None,
        "confidence": "medium",
        "correlation_ids": [],
        "description": f"static-catalog declared client route {path}",
        "evidence": {
            "ast_node_type": "Literal",
            "column": column,
            "end_column": None,
            "end_line": None,
            "file_hash": case.source_sha256,
            "file_url": _FILE_URL,
            "line": line,
            "original_column": None,
            "original_file_url": None,
            "original_line": None,
            "snippet": case.source,
            "snippet_lines": [1, len(case.source.splitlines())],
        },
        "extracted_value": path,
        "impact_score": 0.0,
        "likelihood_score": 0.0,
        "masked_value": None,
        "meaning": {
            "schema_version": 1, "kind": "route_definition", "basis": "syntax",
            "execution": "not_applicable", "security_impact": "not_assessed",
            "source_context_roles": [], "source_context_basis": "none",
            "limitations": ["runtime_route_availability_unverified"],
        },
        "metadata": {
            "catalog_size": 2,
            "chunk": None,
            "component": None,
            "declaration_name": declaration_name,
            "framework": "static-catalog",
            "is_first_party": True,
            "kind": "route_catalog",
            "member_name": member_name,
            "parent_path": "",
            "raw_path": path,
            "reachability": "unknown",
            "redirect_to": None,
            "resolution_status": "static",
            "sensitive": sensitive,
        },
        "risk_score": 0.0,
        "risk_tier": None,
        "rule_id": "route-detector",
        "severity": "info",
        "tags": tags,
        "title": f"Client Route: {path}",
        "value_hash": _VALUE_HASHES[path],
        "value_type": "client_route",
    }


def _expected_findings(case: _Case) -> tuple[str, ...]:
    return tuple(
        sorted(_canonical_json(_expected_finding_payload(case, route)) for route in case.expected_routes)
    )


def _route_tuple_from_result(result: RuleResult) -> tuple[str, str, str, int, int]:
    return (
        result.extracted_value,
        str(result.metadata.get("member_name")),
        str(result.metadata.get("declaration_name")),
        result.line,
        result.column,
    )


def _route_tuple_from_finding(finding: Finding) -> tuple[str, str, str, int, int]:
    return (
        finding.extracted_value,
        str(finding.metadata.get("member_name")),
        str(finding.metadata.get("declaration_name")),
        finding.evidence.line,
        finding.evidence.column,
    )


def _direct_snapshot(case: _Case) -> _AnalysisSnapshot:
    ast = _parse_complete(case.source)
    ir = build_ir(ast, _FILE_URL, case.source_sha256)
    context = AnalysisContext(
        file_url=_FILE_URL,
        file_hash=case.source_sha256,
        source_content=case.source,
    )
    detector = RouteDetector()
    results = tuple(detector.match(ir, context))
    findings = tuple(
        sorted(_canonical_finding(detector.to_finding(result, context)) for result in results)
    )
    return _AnalysisSnapshot(
        findings=findings,
        routes=tuple(sorted(_route_tuple_from_result(result) for result in results)),
        events=_validated_event_tuples(context, case.source),
        work=detector._static_work,
    )


def _engine_snapshot(case: _Case, *, reverse_rule_order: bool) -> _AnalysisSnapshot:
    ast = _parse_complete(case.source)
    ir = build_ir(ast, _FILE_URL, case.source_sha256)
    context = AnalysisContext(
        file_url=_FILE_URL,
        file_hash=case.source_sha256,
        source_content=case.source,
    )
    engine = RuleEngine(Config().rules)
    engine.register_defaults()
    if reverse_rule_order:
        engine.rules.reverse()
    route_detector = next(rule for rule in engine.rules if isinstance(rule, RouteDetector))
    findings = tuple(
        finding for finding in authenticated(engine.analyze(ir, context), context.source_content) if finding.rule_id == "route-detector"
    )
    return _AnalysisSnapshot(
        findings=tuple(sorted(_canonical_finding(finding) for finding in findings)),
        routes=tuple(sorted(_route_tuple_from_finding(finding) for finding in findings)),
        events=_validated_event_tuples(
            context, case.source,
            expected_http_reasons=(
                "implicit_iteration_unresolved", "member_update_semantics_unresolved",
            ) if case.case_id == "V4-runtime-spread-before-final-exact" else (),
        ),
        work=route_detector._static_work,
    )


def _node_program(case: _Case, flag: bool) -> str:
    selector = "({X,Y})" if case.selector == "XY" else case.selector
    truth = "true" if flag else "false"
    return "\n".join(
        (
            f"const flag={truth},tf={truth},xf={truth};",
            'const loadSources=()=>[{Extra:"/extra"}];',
            "let result;",
            "try {",
            case.source,
            f"result={selector};",
            "} catch(error) {",
            'result={ok:false,error:error && error.name || "Unknown"};',
            "}",
            'process.stdout.write(JSON.stringify(result)+"\\n");',
        )
    )


def _node_result(case: _Case, flag: bool) -> object:
    completed = subprocess.run(
        ["node", "-e", _node_program(case, flag)],
        capture_output=True,
        check=False,
        encoding="utf-8",
        errors="strict",
        timeout=2.0,
    )
    assert completed.returncode == 0
    assert completed.stderr == ""
    assert completed.stdout.endswith("\n")
    assert len(completed.stdout.encode("utf-8")) <= 4096
    lines = completed.stdout.splitlines()
    assert len(lines) == 1
    value = json.loads(lines[0])
    assert json.dumps(value, allow_nan=False, separators=(",", ":")) == lines[0]
    return value


def _assert_node_pair(case: _Case) -> None:
    assert _node_result(case, False) == case.node_false
    assert _node_result(case, True) == case.node_true


def _prepare_private(
    case: _Case,
) -> tuple[RouteDetector, AnalysisContext, dict[str, Any], list[dict[str, Any]]]:
    ast = _parse_complete(case.source)
    detector = RouteDetector()
    context = AnalysisContext(
        file_url=_FILE_URL,
        file_hash=case.source_sha256,
        source_content=case.source,
    )
    detector._context = context
    nodes = detector._build_route_scopes(ast)
    return detector, context, ast, nodes


def test_manifest_identity_parse_node_and_resource_contract_is_frozen() -> None:
    case_ids = [case.case_id for case in _CASES]
    sources = [case.source for case in _CASES]
    source_hashes = [case.source_sha256 for case in _CASES]
    manifest = [(case.case_id, case.source_sha256) for case in _CASES]
    digest = sha256(json.dumps(manifest, separators=(",", ":")).encode("utf-8")).hexdigest().upper()
    finding_authority: list[list[object]] = []
    for case in _PUBLIC_CASES:
        for route in case.expected_routes:
            payload = _expected_finding_payload(case, route)
            canonical = _canonical_json(payload)
            evidence = cast(dict[str, object], payload["evidence"])
            metadata = cast(dict[str, object], payload["metadata"])
            assert len(payload) == 20
            assert len(evidence) == 12
            assert len(metadata) == 14
            finding_authority.append(
                [
                    case.case_id,
                    list(route),
                    sha256(canonical.encode("utf-8")).hexdigest(),
                ]
            )
    finding_digest = sha256(
        json.dumps(finding_authority, separators=(",", ":")).encode("utf-8")
    ).hexdigest().upper()

    assert Counter(case_id[0] for case_id in case_ids) == {
        "E": 4,
        "A": 4,
        "V": 4,
        "W": 4,
        "R": 3,
        "T": 18,
        "K": 3,
    }
    assert len(case_ids) == len(set(case_ids)) == 40
    assert len(set(sources)) == len(set(source_hashes)) == 35
    assert digest == _MANIFEST_DIGEST
    assert Counter(case.current_status for case in _CASES) == {"PASS": 11, "FAIL": 29}
    assert Counter(case.selector for case in _CASES) == {
        "ROUTES": 27,
        "Sink": 6,
        "V": 4,
        "XY": 3,
    }
    assert sum(isinstance(case.node_false, str) for case in _CASES) == 4
    assert sum(isinstance(case.node_false, dict) for case in _CASES) == 36
    assert sum(case.node_false == case.node_true for case in _CASES) == 24
    assert sum(case.node_false != case.node_true for case in _CASES) == 16
    assert len(_PUBLIC_CASES) == 30
    assert sum(len(case.expected_routes) for case in _PUBLIC_CASES) == 18
    assert len(finding_authority) == 18
    assert finding_digest == _FINDING_AUTHORITY_DIGEST
    assert sum(bool(case.expected_events) for case in _CASES) == 13
    assert 30 * _PUBLIC_WORK_CAP == 3840
    assert 2 * 30 * _PUBLIC_WORK_CAP == 7680
    assert 3 * 30 * _PUBLIC_WORK_CAP == 11520
    assert 2 * len(_CASES) == 80
    assert 2 * len(_WORK_CASES) * 2 == 16

    for case in _CASES:
        encoded = case.source.encode("utf-8")
        assert case.source.isascii()
        assert "\r" not in case.source
        assert not case.source.endswith("\n")
        assert len(encoded) <= 241
        assert sha256(encoded).hexdigest() == case.source_sha256
        assert _walk_ast(_parse_complete(case.source))
        assert len(case.expected_routes) <= 2
        assert len(case.expected_events) <= 1
        _assert_raw_free(case.expected_events, case.source)


@pytest.mark.parametrize("case", _PUBLIC_CASES, ids=lambda case: case.case_id)
def test_public_composition_preserves_exact_route_and_dependency_truth(
    monkeypatch: pytest.MonkeyPatch,
    case: _Case,
) -> None:
    monkeypatch.setattr(route_module, "_MAX_ROUTE_STATIC_WORK", _PUBLIC_WORK_CAP)
    _assert_node_pair(case)

    first = _direct_snapshot(case)
    repeated = _direct_snapshot(case)
    forward = _engine_snapshot(case, reverse_rule_order=False)
    engine_repeated = _engine_snapshot(case, reverse_rule_order=False)
    reverse = _engine_snapshot(case, reverse_rule_order=True)
    expected_findings = _expected_findings(case)

    assert first == repeated
    for snapshot in (first, repeated, forward, engine_repeated, reverse):
        assert len(snapshot.findings) == len(snapshot.routes)
        assert snapshot.findings == expected_findings
    assert first.routes == forward.routes == engine_repeated.routes == reverse.routes
    assert first.events == forward.events == engine_repeated.events == reverse.events
    assert first.routes == case.expected_routes
    assert first.events == case.expected_events
    assert first.work == forward.work == engine_repeated.work == reverse.work
    assert 0 <= first.work <= _PUBLIC_WORK_CAP
    assert 0 <= first.work + repeated.work <= 2 * _PUBLIC_WORK_CAP
    assert 0 <= forward.work + engine_repeated.work + reverse.work <= 3 * _PUBLIC_WORK_CAP
    assert all(event[0] != "route_static_resolution_budget_exhausted" for event in first.events)
    _assert_raw_free(first.events, case.source)


@pytest.mark.parametrize("case", _WORK_CASES, ids=lambda case: case.case_id)
def test_report_intent_has_zero_semantic_work_or_cap_side_effect(
    monkeypatch: pytest.MonkeyPatch,
    case: _Case,
) -> None:
    _assert_node_pair(case)
    limit = 128 if case.case_id.startswith(("W1", "W2")) else 2
    monkeypatch.setattr(route_module, "_MAX_ROUTE_STATIC_WORK", limit)
    observations: list[_WorkObservation] = []

    for report in (False, True):
        detector, context, ast, _nodes = _prepare_private(case)
        value = _initializer(ast, "V")
        exact = detector._catalog_value_is_exact(
            value,
            report_dynamic_dependency=report,
        )
        facts = tuple(detector._catalog_dependency_facts)
        events = _validated_event_tuples(context, case.source)
        _assert_raw_free(facts, case.source)
        observation = _WorkObservation(
            exact=exact,
            work=detector._static_work,
            facts=facts,
            events=events,
            reported=frozenset(detector._reported_incomplete),
            budget_failed_states=frozenset(detector._catalog_budget_failed_states),
            candidate_work=tuple(sorted(detector._catalog_candidate_work.items())),
            candidate_transactions=tuple(sorted(detector._catalog_candidate_transactions)),
            pending_state=detector._catalog_pending_atomic_work_state,
            active_state=detector._active_catalog_work_state,
            dependency_replay=detector._catalog_dependency_replay,
            restage_without_work=detector._catalog_restage_without_work,
            restage_work=detector._catalog_restage_work,
        )
        assert isinstance(observation.exact, bool)
        assert isinstance(observation.work, int) and not isinstance(observation.work, bool)
        assert 0 <= observation.work <= 2
        assert observation.facts == observation.events == ()
        assert observation.reported == observation.budget_failed_states == frozenset()
        assert observation.candidate_work == observation.candidate_transactions == ()
        assert observation.pending_state is observation.active_state is None
        assert observation.dependency_replay is False
        assert observation.restage_without_work is False
        assert observation.restage_work == 0
        observations.append(observation)

    assert observations[0] == observations[1]
    assert sum(observation.work for observation in observations) <= 4


def _rollback_state(detector: RouteDetector) -> Any:
    state = route_module._RouteCatalogState((0, "ROUTES"), "ROUTES", 0)
    state.whole_state = "container"
    state.atomic_inventory = True
    return state


def _cache_layer_values(fact: tuple[str, str, int]) -> tuple[object, ...]:
    return (
        (),
        None,
        ("normal", None),
        (fact,),
        None,
        (fact,),
        None,
        ("normal", []),
        (fact,),
    )


def _seed_transaction_layer(
    detector: RouteDetector,
    prefix: int,
    label: str,
    fact: tuple[str, str, int],
) -> None:
    source = {"type": "Literal", "value": label}
    binding = (prefix, label)
    member_name = f"member_{label.lower()}"
    version = route_module._RouteValueVersion(
        prefix,
        source,
        exact=True,
        source=source,
        kind=label.lower(),
        runtime_owner=prefix,
        runtime_source_order=prefix,
    )
    detector._binding_versions[binding] = [version]
    detector._member_versions[(binding, member_name)] = [version]
    detector._member_version_source_ids[binding] = {prefix}
    detector._member_version_names[binding] = {member_name: None}
    detector._member_version_index_source_id = prefix
    detector._member_version_epoch = prefix
    detector._member_version_index_epoch = prefix
    detector._member_version_flat[binding] = [(member_name, version)]
    detector._member_version_flat_orders[binding] = [prefix]
    detector._catalog_descriptor_field_work_charged.add(prefix)
    detector._catalog_published_accessor_executions.add((prefix, label))
    detector._catalog_proxy_target_mutations[prefix] = [
        (prefix, prefix, label, member_name, None)
    ]
    detector._catalog_interpreted_callable_owners.add(prefix)
    for index, (name, value) in enumerate(
        zip(_TRANSACTION_CACHE_NAMES, _cache_layer_values(fact), strict=True)
    ):
        cache = cast(dict[object, object], getattr(detector, name))
        cache[(prefix, index)] = deepcopy(value)


def _version_projection(version: Any) -> tuple[object, ...]:
    return (
        id(version),
        version.order,
        version.exact,
        version.kind,
        version.runtime_owner,
        version.runtime_source_order,
        id(version.source),
        id(version.value) if version.value is not None else None,
    )


def _transaction_projection(detector: RouteDetector) -> dict[str, object]:
    return {
        "facts": tuple(detector._catalog_dependency_facts),
        "binding_versions": {
            binding: tuple(_version_projection(version) for version in versions)
            for binding, versions in detector._binding_versions.items()
        },
        "member_versions": {
            binding_member: tuple(_version_projection(version) for version in versions)
            for binding_member, versions in detector._member_versions.items()
        },
        "member_version_source_ids": {
            binding: frozenset(source_ids)
            for binding, source_ids in detector._member_version_source_ids.items()
        },
        "member_version_names": {
            binding: tuple(names)
            for binding, names in detector._member_version_names.items()
        },
        "member_version_index_source_id": detector._member_version_index_source_id,
        "member_version_epoch": detector._member_version_epoch,
        "member_version_index_epoch": detector._member_version_index_epoch,
        "member_version_flat": {
            binding: tuple(
                (member_name, _version_projection(version))
                for member_name, version in versions
            )
            for binding, versions in detector._member_version_flat.items()
        },
        "member_version_flat_orders": {
            binding: tuple(orders)
            for binding, orders in detector._member_version_flat_orders.items()
        },
        "descriptor_field_work_charged": frozenset(
            detector._catalog_descriptor_field_work_charged
        ),
        "published_accessor_executions": frozenset(
            detector._catalog_published_accessor_executions
        ),
        "proxy_target_mutations": deepcopy(detector._catalog_proxy_target_mutations),
        "interpreted_callable_owners": frozenset(
            detector._catalog_interpreted_callable_owners
        ),
        "caches": tuple(
            (name, deepcopy(getattr(detector, name))) for name in _TRANSACTION_CACHE_NAMES
        ),
    }


def _assert_cache_layers(
    detector: RouteDetector,
    layers: tuple[tuple[int, tuple[str, str, int]], ...],
) -> None:
    for index, name in enumerate(_TRANSACTION_CACHE_NAMES):
        expected = {
            (prefix, index): deepcopy(_cache_layer_values(fact)[index])
            for prefix, fact in layers
        }
        assert getattr(detector, name) == expected


def _assert_transaction_terminal(detector: RouteDetector) -> None:
    assert detector._catalog_candidate_transactions == {}
    assert detector._catalog_candidate_work == {}
    assert detector._catalog_budget_failed_states == set()
    assert detector._catalog_pending_atomic_work_state is None
    assert detector._active_catalog_work_state is None
    assert detector._catalog_dependency_replay is False
    assert detector._catalog_restage_without_work is False
    assert detector._catalog_restage_work == 0


def _assert_wrapper_rollback_bookkeeping(
    detector: RouteDetector,
    *,
    epoch: int,
    call_ids: set[int],
    state_bindings: set[tuple[int, str]],
) -> None:
    assert detector._catalog_budget_rollback_epoch == epoch
    assert detector._catalog_rolled_back_bulk_calls == call_ids
    assert detector._catalog_rolled_back_state_bindings == state_bindings


def _assert_direct_restore_phase_clean(
    detector: RouteDetector,
    context: AnalysisContext,
    source: str,
) -> None:
    assert _validated_event_tuples(context, source) == ()
    assert detector._reported_incomplete == set()
    _assert_transaction_terminal(detector)
    _assert_wrapper_rollback_bookkeeping(
        detector,
        epoch=0,
        call_ids=set(),
        state_bindings=set(),
    )


def _exercise_published_rollback(case: _Case) -> None:
    detector, context, _ast, _nodes = _prepare_private(case)
    base_fact = ("BASE", "baseline", 1)
    outer_fact = ("OUTER", "outer", 2)
    _seed_transaction_layer(detector, 101, "BASE", base_fact)
    baseline = _transaction_projection(detector)
    _assert_cache_layers(detector, ((101, base_fact),))
    _assert_direct_restore_phase_clean(detector, context, case.source)
    state = _rollback_state(detector)
    transaction = route_module._RouteCatalogBudgetTransaction(detector, state.binding)
    call_id = 404
    transaction.call_ids.add(call_id)
    detector._catalog_candidate_transactions[id(state)] = transaction
    detector._catalog_pending_atomic_work_state = state
    _seed_transaction_layer(detector, 202, "OUTER", outer_fact)
    detector._observe_dependency_fact(
        "ROLLED_BACK",
        "conditional_scalar_assignment",
        2,
        publish=True,
    )
    _assert_cache_layers(detector, ((101, base_fact), (202, outer_fact)))
    assert tuple(detector._catalog_dependency_facts) == (
        ("ROLLED_BACK", "conditional_scalar_assignment", 2),
    )
    assert _validated_event_tuples(context, case.source) == (
        (
            "route_catalog_dynamic_mutation",
            "ROLLED_BACK",
            "conditional_scalar_assignment",
            2,
            None,
            None,
        ),
    )
    assert detector._reported_incomplete == {"route_catalog_dynamic_mutation"}
    pending = detector._catalog_candidate_transactions.pop(id(state))
    detector._restore_catalog_budget_transaction(pending)

    _assert_wrapper_rollback_bookkeeping(
        detector,
        epoch=1,
        call_ids={call_id},
        state_bindings={state.binding},
    )
    assert _transaction_projection(detector) == baseline
    _assert_cache_layers(detector, ((101, base_fact),))
    assert tuple(detector._catalog_dependency_facts) == ()
    assert _validated_event_tuples(context, case.source) == ()
    assert detector._reported_incomplete == set()
    detector._observe_dependency_fact(
        "GENUINE",
        "conditional_scalar_assignment",
        9,
        publish=True,
    )
    events = _validated_event_tuples(context, case.source)
    facts = tuple(detector._catalog_dependency_facts)
    _assert_raw_free(facts, case.source)

    assert facts == (("GENUINE", "conditional_scalar_assignment", 9),)
    assert events == case.expected_events
    assert detector._reported_incomplete == {"route_catalog_dynamic_mutation"}
    _assert_transaction_terminal(detector)


def _exercise_exception_rollback(monkeypatch: pytest.MonkeyPatch, case: _Case) -> None:
    detector, context, ast, _nodes = _prepare_private(case)
    base_fact = ("BASE", "baseline", 1)
    outer_fact = ("OUTER", "outer", 2)
    detector._observe_dependency_fact(*base_fact, publish=False)
    _seed_transaction_layer(detector, 101, "BASE", base_fact)
    baseline = _transaction_projection(detector)
    _assert_cache_layers(detector, ((101, base_fact),))
    _assert_direct_restore_phase_clean(detector, context, case.source)
    call = next(
        node
        for node in _walk_ast(ast)
        if node.get("type") == "CallExpression"
        and isinstance(node.get("callee"), dict)
        and node["callee"].get("type") == "MemberExpression"
    )
    receiver = cast(list[dict[str, Any]], call["arguments"])[0]
    binding = detector._route_binding("ROUTES", receiver)
    state = route_module._RouteCatalogState(binding, "ROUTES", 0)
    state.whole_state = "container"
    state.atomic_inventory = True
    states = {binding: state}

    def raise_after_publication(
        owner: RouteDetector,
        _call: dict[str, Any],
        _states: dict[tuple[int, str], Any],
        _aliases: dict[tuple[int, str], tuple[int, str]],
        _state_order: list[Any],
    ) -> bool:
        _seed_transaction_layer(owner, 202, "OUTER", outer_fact)
        owner._observe_dependency_fact(
            "LEAK",
            "conditional_scalar_assignment",
            7,
            publish=True,
        )
        owner._catalog_candidate_work[id(state)] = 3
        owner._catalog_candidate_transactions[id(state)] = (
            route_module._RouteCatalogBudgetTransaction(owner, state.binding)
        )
        owner._catalog_budget_failed_states.add(id(state))
        owner._catalog_pending_atomic_work_state = state
        raise RuntimeError("f5 transaction rollback sentinel")

    monkeypatch.setattr(RouteDetector, "_apply_catalog_bulk_call_impl", raise_after_publication)
    with pytest.raises(RuntimeError, match="^f5 transaction rollback sentinel$"):
        detector._apply_catalog_bulk_call(call, states, {}, [state])

    _assert_wrapper_rollback_bookkeeping(
        detector,
        epoch=1,
        call_ids={id(call)},
        state_bindings={state.binding},
    )
    events = _validated_event_tuples(context, case.source)
    facts = tuple(detector._catalog_dependency_facts)
    _assert_raw_free(facts, case.source)
    assert _transaction_projection(detector) == baseline
    _assert_cache_layers(detector, ((101, base_fact),))
    assert facts == (("BASE", "baseline", 1),)
    assert events == ()
    assert detector._reported_incomplete == set()
    _assert_transaction_terminal(detector)


def _exercise_nested_restore(case: _Case) -> None:
    detector, context, _ast, _nodes = _prepare_private(case)
    base_fact = ("BASE", "baseline", 1)
    outer_fact = ("OUTER", "outer", 2)
    inner_fact = ("INNER", "inner", 3)
    detector._observe_dependency_fact(*base_fact, publish=False)
    _seed_transaction_layer(detector, 101, "BASE", base_fact)
    baseline = _transaction_projection(detector)
    _assert_cache_layers(detector, ((101, base_fact),))
    _assert_direct_restore_phase_clean(detector, context, case.source)
    state = _rollback_state(detector)
    outer = route_module._RouteCatalogBudgetTransaction(detector, state.binding)

    detector._observe_dependency_fact(*outer_fact, publish=False)
    _seed_transaction_layer(detector, 202, "OUTER", outer_fact)
    outer_projection = _transaction_projection(detector)
    _assert_cache_layers(detector, ((101, base_fact), (202, outer_fact)))
    _assert_direct_restore_phase_clean(detector, context, case.source)
    inner = route_module._RouteCatalogBudgetTransaction(detector, state.binding)

    detector._observe_dependency_fact(*inner_fact, publish=False)
    _seed_transaction_layer(detector, 303, "INNER", inner_fact)
    inner_projection = _transaction_projection(detector)
    assert inner_projection != outer_projection != baseline
    _assert_cache_layers(
        detector,
        ((101, base_fact), (202, outer_fact), (303, inner_fact)),
    )
    assert tuple(detector._catalog_dependency_facts) == (base_fact, outer_fact, inner_fact)
    _assert_direct_restore_phase_clean(detector, context, case.source)

    inner.restore(detector)
    assert _transaction_projection(detector) == outer_projection
    _assert_cache_layers(detector, ((101, base_fact), (202, outer_fact)))
    assert tuple(detector._catalog_dependency_facts) == (base_fact, outer_fact)
    _assert_direct_restore_phase_clean(detector, context, case.source)

    outer.restore(detector)
    assert _transaction_projection(detector) == baseline
    _assert_cache_layers(detector, ((101, base_fact),))
    assert tuple(detector._catalog_dependency_facts) == (base_fact,)
    _assert_direct_restore_phase_clean(detector, context, case.source)
    _assert_transaction_terminal(detector)
    _assert_raw_free(tuple(detector._catalog_dependency_facts), case.source)


@pytest.mark.parametrize("case", _ROLLBACK_CASES, ids=lambda case: case.case_id)
def test_dependency_fact_transactions_restore_all_observable_state(
    monkeypatch: pytest.MonkeyPatch,
    case: _Case,
) -> None:
    _assert_node_pair(case)
    if case.case_id.startswith("R1"):
        _exercise_published_rollback(case)
    elif case.case_id.startswith("R2"):
        _exercise_exception_rollback(monkeypatch, case)
    else:
        _exercise_nested_restore(case)


@pytest.mark.parametrize("case", _KEY_CASES, ids=lambda case: case.case_id)
def test_dependency_fact_sidecar_requires_exact_source_identity_and_read_order(
    case: _Case,
) -> None:
    _assert_node_pair(case)
    detector, context, ast, _nodes = _prepare_private(case)
    x_value = _initializer(ast, "X")
    y_value = _initializer(ast, "Y")
    assert x_value.get("type") == y_value.get("type") == "CallExpression"
    x_arguments = cast(list[dict[str, Any]], x_value.get("arguments"))
    y_arguments = cast(list[dict[str, Any]], y_value.get("arguments"))
    a_source = x_arguments[1]
    b_source = y_arguments[1]
    read_order = detector._read_order(y_value, None)
    cache_key = (
        (id(a_source), read_order)
        if case.case_id.startswith("K1")
        else (id(b_source), read_order + 1)
        if case.case_id.startswith("K2")
        else (id(b_source), read_order)
    )
    fact = (("FOREIGN", "conditional_scalar_assignment", 99),)
    detector._catalog_assign_dependency_facts_cache[cache_key] = fact

    result = detector._catalog_static_composition(
        y_value,
        read_order,
        report_dynamic_dependency=True,
    )
    assert isinstance(result, dict)
    assert result.get("type") == "ObjectExpression"
    assert '"/b"' in json.dumps(result, allow_nan=False, separators=(",", ":"))
    assert detector._static_work <= _PUBLIC_WORK_CAP

    expected_facts = fact if case.case_id.startswith("K3") else ()
    facts = tuple(detector._catalog_dependency_facts)
    events = _validated_event_tuples(context, case.source)
    _assert_raw_free(facts, case.source)
    assert facts == expected_facts
    assert events == case.expected_events
