"""Native JavaScript semantics and full rollback authority for Route dependency facts."""

from __future__ import annotations

import json
import subprocess
from copy import deepcopy
from dataclasses import dataclass
from enum import Enum
from hashlib import sha256
from typing import Any, cast

import pytest

import bundleInspector.rules.detectors.routes as route_module
from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.detectors.routes import RouteDetector
from bundleInspector.storage.models import Finding

_FILE_URL = "route-dependency-fact-native-semantics-authority.js"
_WORKER_SHA256 = "AB7EE8A1065CCE0267BF13304DBBEDE717A304FA2D4AAA5A334EB5C502EE136E"
_RECORD_HASHES = {
    "A": "DF2A5453A634BB660228489BC8F8AE01D6A5A54CFD09142105D03BB79C30D991",
    "E": "FC74FEA75BB5C8F30365D75BF2DCC13D1BAC8E8CF956F906E5EAFE72949EA4E8",
    "O": "CDD8BEAF76CF0B78D8F3B0CE8D49D788F21B29FA144776219678D17F0AAC351D",
    "T": "18E6ED926BE283A8269C4895732ACDA2E35FB0E396B0FDF64CA6883A504138E6",
}
_RECORD_OK = {"A": True, "E": False, "O": True, "T": False}
_CACHE_NAMES = (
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
_WORKER = (
    'const crypto=require("node:crypto");\n'
    'const {source}=JSON.parse(require("node:fs").readFileSync(0,"utf8"));\n'
    "let record;\n"
    "try{\n"
    " const routes=Function(source+\"\\n;return typeof ROUTES==='undefined'?null:ROUTES;\")();\n"
    ' const pairs=routes&&typeof routes==="object"?Object.keys(routes).sort().map(k=>[k,routes[k]]).filter(([,v])=>typeof v==="string"&&v.startsWith("/")):[];\n'
    " record={error:null,ok:true,routes:pairs};\n"
    '}catch(error){record={error:error&&error.name||"Error",ok:false,routes:[]};}\n'
    'process.stdout.write(crypto.createHash("sha256").update(JSON.stringify(record)).digest("hex").toUpperCase()+"\\n");'
)


@dataclass(frozen=True, slots=True, repr=False)
class _Side:
    role: str
    source: str
    source_bytes: int
    source_sha256: str
    record_code: str
    record_sha256: str
    finding_rows: tuple[tuple[object, ...], ...]


@dataclass(frozen=True, slots=True, repr=False)
class _Case:
    pytest_id: str
    internal_id: str
    requirement: str
    sides: tuple[_Side, _Side]
    rejected_findings: tuple[tuple[str, str], ...]
    rejected_events: tuple[tuple[object, ...], ...]
    rejected_facts: tuple[tuple[object, ...], ...]
    mismatch: str


@dataclass(frozen=True, slots=True, repr=False)
class _Observation:
    finding_rows: tuple[tuple[object, ...], ...]
    route_pairs: tuple[tuple[str, str], ...]
    events: tuple[tuple[object, ...], ...]
    facts: tuple[tuple[object, ...], ...]
    terminal: tuple[object, ...]
    work: int


_CASES_JSON = r"""[["case-00","accessor_backing","target setter side effect then final getter read",[["P","const target={_v:\"/old\",get Admin(){return this._v},set Admin(v){this._v=v}};\nconst ROUTES={Home:\"/home\",Admin:Object.assign(target,{Admin:\"/admin\"}).Admin};",157,"5CAB1A1D5C9A3BC237AE70059C729C10F37D9F8C9BE0F6B1F1A58E41C4809272","A","DF2A5453A634BB660228489BC8F8AE01D6A5A54CFD09142105D03BB79C30D991",[["/admin","Admin",2,2,61,"2AFBC3A0535F6E38C3CE62C7EEEE37B56394AE1A91447AD4E02F2672AE639387"],["/home","Home",2,2,19,"25BC70C19617AADBC34AFA80D80A6FBF68AE904CCC7B5E1B77FE9F77FE96336F"]]],["C","const target={get Admin(){return \"/old\"},set Admin(v){}};\nconst ROUTES={Home:\"/home\",Admin:Object.assign(target,{Admin:\"/admin\"}).Admin};",137,"F188568F54A64E49086531795563A4600317C2E05A63D83D13A5F886E4858C43","O","CDD8BEAF76CF0B78D8F3B0CE8D49D788F21B29FA144776219678D17F0AAC351D",[["/home","Home",2,2,19,"53FFB6033FE128870FD51C02D91B374CC894AEF48DEE443F62EB8E12D922D53E"],["/old","Admin",2,1,33,"402489BC4414F56D7B22AFFAFD9E9F21249FAD4B40AF1E6AD736FCB30A7CEB98"]]]],[["/home","Home"]],[["route_catalog_dynamic_mutation","ROUTES","declaration_initializer",2]],[],"FN-and-event"],["case-01","accessor_throw","uncaught target setter abrupt suppresses whole declaration",[["P","const target={get Admin(){return \"/old\"},set Admin(v){throw new Error(\"x\")}};\nconst ROUTES={Home:\"/home\",Admin:Object.assign(target,{Admin:\"/admin\"}).Admin};",157,"332DB53FDB545B9BA74ABCCAAEFE7E150ED3C283064FC4D675C208F034620D42","E","FC74FEA75BB5C8F30365D75BF2DCC13D1BAC8E8CF956F906E5EAFE72949EA4E8",[]],["C","const target=Object.freeze({get Admin(){return \"/old\"},set Admin(v){}});\nconst ROUTES={Home:\"/home\",Admin:Object.assign(target,{Admin:\"/admin\"}).Admin};",152,"F5364B5ED5BB0E29A682C41C4EC8C1B7E65A357516F84A519F3CB75BE9B06134","O","CDD8BEAF76CF0B78D8F3B0CE8D49D788F21B29FA144776219678D17F0AAC351D",[["/home","Home",2,2,19,"B749FA30F49A5072D7B0C07D7A6A2371E2AF7B75ABCB7DAC830FB8069042AC9C"],["/old","Admin",2,1,47,"E0031B5A0A605AC4BEFD239A6C09E15194647F3CE4B3481C5CDAB468DE8BAD4F"]]]],[["/home","Home"]],[["route_catalog_dynamic_mutation","ROUTES","declaration_initializer",2]],[],"FP-after-abrupt"],["case-02","unrelated_getter_throw","enumerable unrelated getter abrupt in own-key order",[["P","const Source={get A(){throw new Error(\"x\")},Admin:\"/admin\"};\nconst ROUTES={Home:\"/home\",Admin:Object.assign({},Source).Admin};",126,"8376F7A1E18DF4E1C229D3E09D2F056ECDEA85B1124DE965DBE4A57995922290","E","FC74FEA75BB5C8F30365D75BF2DCC13D1BAC8E8CF956F906E5EAFE72949EA4E8",[]],["C","const Source={get A(){return \"/old\"},Admin:\"/admin\"};\nconst ROUTES={Home:\"/home\",Admin:Object.assign({},Source).Admin};",119,"C7D4E1231E880F253D8E21B9DA3CA837FD27CF080EDC662F9918226F9C41E5FC","A","DF2A5453A634BB660228489BC8F8AE01D6A5A54CFD09142105D03BB79C30D991",[["/admin","Admin",2,1,43,"A67D70A99552006ABF5BC81A463BB6B81524F40D320F2507497EAFD392894732"],["/home","Home",2,2,19,"411A1B0710DC2DE4010C8B04EB94582C253D0D95FCAD85DE295B4BD252F1D2D0"]]]],[["/home","Home"]],[["route_catalog_dynamic_mutation","ROUTES","declaration_initializer",2]],[],"FP-after-abrupt"],["case-03","integer_getter_throw","integer-index getter abrupt before string key",[["P","const Source={Admin:\"/admin\",get 0(){throw new Error(\"x\")}};\nconst ROUTES={Home:\"/home\",Admin:Object.assign({},Source).Admin};",126,"2BB64FD35DEB7F62BBC061DD5A79620A76B6000671F4C580C4CCCE235DC43157","E","FC74FEA75BB5C8F30365D75BF2DCC13D1BAC8E8CF956F906E5EAFE72949EA4E8",[]],["C","const Source={Admin:\"/admin\",get 0(){return \"/old\"}};\nconst ROUTES={Home:\"/home\",Admin:Object.assign({},Source).Admin};",119,"8787EEBD3D225663495FC10ED247FB63918AE979166425567A14237579C1C64E","A","DF2A5453A634BB660228489BC8F8AE01D6A5A54CFD09142105D03BB79C30D991",[["/admin","Admin",2,1,20,"251009C8B4C47F6CDD6E36A1D3C2DD636207493B35E02E7412F6A0516A69A83A"],["/home","Home",2,2,19,"84C09D39B380020CC5196713E36C50619BB0712F22C4502B1BDB2B03210FE008"]]]],[["/home","Home"]],[["route_catalog_dynamic_mutation","ROUTES","declaration_initializer",2]],[],"FP-after-abrupt"],["case-04","empty_proxy","empty Proxy source transparency",[["P","const Source=new Proxy({Admin:\"/admin\"},{});\nconst ROUTES={Home:\"/home\",Admin:Object.assign({},Source).Admin};",110,"25F3DEB3E753C5DE3883D1C628F2CD15939EC48CD12A2AA2D317BBF4F8DDFF55","A","DF2A5453A634BB660228489BC8F8AE01D6A5A54CFD09142105D03BB79C30D991",[["/admin","Admin",2,1,30,"B8A7B042831B8D9AD656164BD2F8726DF8AEB9B21D58C0164D00734AC13C1A95"],["/home","Home",2,2,19,"882EFBB31582F032D1E1CAB04A1E6518F9C006BB5B1C263E90363321EA817A75"]]],["C","const Source={Admin:\"/admin\"};\nconst ROUTES={Home:\"/home\",Admin:Object.assign({},Source).Admin};",96,"B47FB8BB9D76E665A6408F90C063052B017B86B3955830DBEBDA9FDDE9940561","A","DF2A5453A634BB660228489BC8F8AE01D6A5A54CFD09142105D03BB79C30D991",[["/admin","Admin",2,1,20,"F674BA7327077AED5B076F3889C7F23732DCB17A2DE6AF459C096F121A9B8182"],["/home","Home",2,2,19,"C52CBA3277B073ACEA535B5BD24E89803A09D9E5EA5AE5FBC3EF18F71D1701BF"]]]],[["/home","Home"]],[["route_catalog_dynamic_mutation","ROUTES","declaration_initializer",2]],[],"FN-and-event"],["case-05","nested_empty_proxy","nested empty Proxy source transparency",[["P","const Source=new Proxy(new Proxy({Admin:\"/admin\"},{}),{});\nconst ROUTES={Home:\"/home\",Admin:Object.assign({},Source).Admin};",124,"04AAF678AC9F1C8D665470423146B1609ED638F9D725B127DC14183859E70C0A","A","DF2A5453A634BB660228489BC8F8AE01D6A5A54CFD09142105D03BB79C30D991",[["/admin","Admin",2,1,40,"F803BF3FBE7AC0D5041F39510B4B39151D2C88FE8ADA67E71A4F1958C13E4B07"],["/home","Home",2,2,19,"C2C728068EF183CC5BD75EE34A4E3CF445237E213768450F16078E63F3D7C915"]]],["C","const Source=new Proxy({Admin:\"/admin\"},{get(target,key){if(key===\"Admin\")return \"/old\";return target[key]}});\nconst ROUTES={Home:\"/home\",Admin:Object.assign({},Source).Admin};",176,"D1ADDF7A790A54A25B2CB863711950DFDCDA9E8AAFD6EBC5414988677EB5BABC","O","CDD8BEAF76CF0B78D8F3B0CE8D49D788F21B29FA144776219678D17F0AAC351D",[["/home","Home",2,2,19,"ECA7CE2D2858C13E97FD6AB25224441307C342DB7337EEA2039CA682FD73B52E"],["/old","Admin",2,1,81,"C27097572028A1F9D556474843C2C3973536E3F77ED1B3F7E152D8F4BEAC7517"]]]],[["/home","Home"]],[["route_catalog_dynamic_mutation","ROUTES","declaration_initializer",2]],[],"FN-and-event"],["case-06","nonenumerable_source","nonenumerable getter is not read",[["P","const Source=Object.defineProperties({Admin:\"/admin\"},{A:{get(){throw new Error(\"x\")},enumerable:false}});\nconst ROUTES={Home:\"/home\",Admin:Object.assign({},Source).Admin};",172,"C79CE1BAC7A7347CF0BC1F3344097CFB2800A2EE6F1276ADBA4A58B0D81DD299","A","DF2A5453A634BB660228489BC8F8AE01D6A5A54CFD09142105D03BB79C30D991",[["/admin","Admin",2,1,44,"2DD5E9CE5FBAA1BF235C2152F3E3FC9F151B6FC0C667C77302F09FDD14945EAE"],["/home","Home",2,2,19,"4DA682C2710CD9ED952D3A3BCCFE89BAA1EB9006CDD167F98CFF4AC945792EBE"]]],["C","const Source=Object.defineProperties({Admin:\"/admin\"},{A:{get(){throw new Error(\"x\")},enumerable:true}});\nconst ROUTES={Home:\"/home\",Admin:Object.assign({},Source).Admin};",171,"35B94BB59B949EAE01FEB8BCCDCAE1A64D367111D53B32633594D56A7EED3BDD","E","FC74FEA75BB5C8F30365D75BF2DCC13D1BAC8E8CF956F906E5EAFE72949EA4E8",[]]],[["/home","Home"]],[["route_catalog_dynamic_mutation","ROUTES","declaration_initializer",2]],[],"FN-and-event"],["case-07","define_backing","defineProperties getter this is target",[["P","const ROUTES={Home:\"/home\",Admin:Object.defineProperties({}, {_v:{value:\"/admin\"},Admin:{get(){return this._v},enumerable:true}}).Admin};",137,"BD600416569F40138180033DB9607A8F8DD9AAFECD4C507D6A8FFEFEB0C259AB","A","DF2A5453A634BB660228489BC8F8AE01D6A5A54CFD09142105D03BB79C30D991",[["/admin","Admin",2,1,72,"A4CCB4A8C807C176916B4D10B9D5AD2DBE3E3620657600D69CC68A2279E8D65E"],["/home","Home",2,1,19,"B656B583DDD883F0619A7CC876F46A139DC0FFB5C9E075C373ADDC34278853DF"]]],["C","const ROUTES={Home:\"/home\",Admin:Object.defineProperties({}, {Admin:{get(){return \"/admin\"},enumerable:true}}).Admin};",118,"D65C397C991370D16529B36D5645FD4F17B6B68A4E81EE4F16590C0E6DF7DEA1","A","DF2A5453A634BB660228489BC8F8AE01D6A5A54CFD09142105D03BB79C30D991",[["/admin","Admin",2,1,82,"272B477F073284858022728F0F69E249A147EC65DE7EE2C16C4B8332870833FC"],["/home","Home",2,1,19,"64E0C633BC6EC2CB9D8FA7AC440B29F0FC3DBD2F5E434CD09B9A735149D09B9F"]]]],[["/home","Home"]],[["route_catalog_dynamic_mutation","ROUTES","declaration_initializer",1]],[],"FN-and-event"],["case-08","descriptor_extra","extra descriptor field ignored",[["P","const ROUTES={Home:\"/home\",Admin:Object.defineProperties({}, {Admin:{extra:1,value:\"/admin\",enumerable:true}}).Admin};",118,"1EEEC870A6F27C7054C55FA8B2B984363BA571503694193779D36A525CB4F3D4","A","DF2A5453A634BB660228489BC8F8AE01D6A5A54CFD09142105D03BB79C30D991",[["/admin","Admin",2,1,83,"9E2ECECD4D3A5363476D44D31F0D4ED0DD74248276B9505ADEF3A12BA5ABC4B9"],["/home","Home",2,1,19,"D54BF270F36DF7B844D923A0B5EDF716B22955665B95A6EABFF5624E19D64C65"]]],["C","const ROUTES={Home:\"/home\",Admin:Object.defineProperties({}, {Admin:{value:\"/admin\",get(){return()=>\"/old\"},enumerable:true}}).Admin};",134,"D68152827B068A50DA14A596D04395BEC664DD60D8C62919A7052054E0F22413","T","18E6ED926BE283A8269C4895732ACDA2E35FB0E396B0FDF64CA6883A504138E6",[]]],[["/home","Home"]],[["route_catalog_dynamic_mutation","ROUTES","declaration_initializer",1]],[],"FN-and-event"],["case-09","proxy_target","empty Proxy target transparency",[["P","const T=new Proxy({Admin:\"/old\"},{});\nconst ROUTES={Home:\"/home\",Admin:Object.assign(T,{Admin:\"/admin\"}).Admin};",112,"EB81EAD5572D1CA0C460E459002C577BCDCFEC3BD258F5B278E3929A5A5C0752","A","DF2A5453A634BB660228489BC8F8AE01D6A5A54CFD09142105D03BB79C30D991",[["/admin","Admin",2,2,56,"CED0FE49929CC89C58E0642FC7DC2C1CBFE5A2A8364A2F73B54A1685156174FE"],["/home","Home",2,2,19,"36DE69BEAA9A12EA3FDC1A529093DE37C6698EE297215D14A67AF7A468A7D4AE"]]],["C","const T=new Proxy({Admin:\"/old\"},{set(){return false}});\nconst ROUTES={Home:\"/home\",Admin:Object.assign(T,{Admin:\"/admin\"}).Admin};",131,"5589EE382943EAF8BB6DB19145BC79A0790C1EC1F5F0636C26791316FAACC5EC","T","18E6ED926BE283A8269C4895732ACDA2E35FB0E396B0FDF64CA6883A504138E6",[]]],[["/home","Home"]],[["route_catalog_dynamic_mutation","ROUTES","declaration_initializer",2]],[],"FN-and-event"],["case-10","caught_partial_alias","caught source abrupt retains earlier writes and alias",[["P","const target={Home:\"/home\"};\ntry{Object.assign(target,{Admin:\"/admin\"},{get Z(){throw new Error(\"x\")}})}catch(e){}\nconst ROUTES=target;",135,"C66EFBDDF4AE02AD8AEFC3866FE01C5F83282E6BDE96E4156C110333843C2B8E","A","DF2A5453A634BB660228489BC8F8AE01D6A5A54CFD09142105D03BB79C30D991",[["/admin","Admin",2,2,32,"33656155FB77E3891F094180C9EA69DB169B47396968FB7B2BB0673E6CB8405F"],["/home","Home",2,1,19,"EEE95D4AE4045F39EBE93F6934F6A3D1AFED020EA72792C2B6B50C552B0D2CC1"]]],["C","const target={Home:\"/home\"};\nObject.assign(target,{Admin:\"/admin\"},{get Z(){throw new Error(\"x\")}});\nconst ROUTES=target;",121,"773A91B0426F1E003B77896A365591EA079515A0946E15944D771C028993C6FF","E","FC74FEA75BB5C8F30365D75BF2DCC13D1BAC8E8CF956F906E5EAFE72949EA4E8",[]]],[["/home","Home"]],[],[],"FN-partial-write"],["case-11","caught_partial_setter","caught target setter abrupt retains earlier writes",[["P","const target={Home:\"/home\",set Z(v){throw new Error(\"x\")}};\ntry{Object.assign(target,{Admin:\"/admin\",Z:\"boom\"})}catch(e){}\nconst ROUTES=target;",143,"CF60C1CAE8F4C902FDBC0ECDFE987780631A51ED4F703CE6E26C9825D94C4970","A","DF2A5453A634BB660228489BC8F8AE01D6A5A54CFD09142105D03BB79C30D991",[["/admin","Admin",2,2,32,"6DD2A735C6648A1F00131D0787A376C0DB99723407E62ACC702535D55BDA4F6A"],["/home","Home",2,1,19,"C4C9E45F90838762D639BF2D64BD543A225DF6B2C1C6B57AF4F8147FAB68F999"]]],["C","const target={Home:\"/home\",set Z(v){}};\nObject.assign(target,{Admin:\"/admin\",Z:\"ok\"});\nconst ROUTES=target;",107,"2CD3A85C82474427A135A8D06F05DF3C6F70D672490D3A818557F70C96B9484D","A","DF2A5453A634BB660228489BC8F8AE01D6A5A54CFD09142105D03BB79C30D991",[["/admin","Admin",2,2,28,"BDE1FD57B7D4C08C05BAAB58EB573AB4419C92EF973631E3D12EB832DCB69558"],["/home","Home",2,1,19,"94ACC34994FB9494FF9045786F2C11A462DC2F6BD071AE54E3691E141BDB4F00"]]]],[["/home","Home"]],[],[],"FN-partial-write"]]"""


def _load_cases() -> tuple[_Case, ...]:
    rows = cast(list[list[object]], json.loads(_CASES_JSON))
    cases: list[_Case] = []
    for row in rows:
        raw_sides = cast(list[list[object]], row[3])
        sides = tuple(
            _Side(
                role=cast(str, side[0]),
                source=cast(str, side[1]),
                source_bytes=cast(int, side[2]),
                source_sha256=cast(str, side[3]),
                record_code=cast(str, side[4]),
                record_sha256=cast(str, side[5]),
                finding_rows=tuple(tuple(item) for item in cast(list[list[object]], side[6])),
            )
            for side in raw_sides
        )
        cases.append(
            _Case(
                pytest_id=cast(str, row[0]),
                internal_id=cast(str, row[1]),
                requirement=cast(str, row[2]),
                sides=cast(tuple[_Side, _Side], sides),
                rejected_findings=tuple(
                    cast(tuple[str, str], tuple(item)) for item in cast(list[list[str]], row[4])
                ),
                rejected_events=tuple(tuple(item) for item in cast(list[list[object]], row[5])),
                rejected_facts=tuple(tuple(item) for item in cast(list[list[object]], row[6])),
                mismatch=cast(str, row[7]),
            )
        )
    return tuple(cases)


_CASES = _load_cases()

_NATIVE_RECORDS = {
    "A": {"error": None, "ok": True, "routes": [["Admin", "/admin"], ["Home", "/home"]]},
    "E": {"error": "Error", "ok": False, "routes": []},
    "O": {"error": None, "ok": True, "routes": [["Admin", "/old"], ["Home", "/home"]]},
    "T": {"error": "TypeError", "ok": False, "routes": []},
}
_VALUE_HASHES = {
    "/admin": "84a04c248965d239",
    "/home": "2cc974af6afc822c",
    "/old": "6d69407ea481e45e",
}
_EXPECTED_TERMINAL = (
    None,
    (False, None),
    (),
    (),
    (),
    (),
    0,
    None,
    False,
    (),
    (False, 0),
)


def _require(condition: bool, ordinal: int) -> None:
    if not condition:
        raise AssertionError(f"route-f6-oracle-{ordinal:03d}") from None


def _canonical_bytes(value: object) -> bytes:
    return json.dumps(
        value,
        allow_nan=False,
        ensure_ascii=True,
        separators=(",", ":"),
        sort_keys=True,
    ).encode("ascii")


def _digest(value: object) -> str:
    return sha256(_canonical_bytes(value)).hexdigest().upper()


def _parse_complete(source: str) -> dict[str, Any]:
    parsed = parse_js(source)
    if (
        not parsed.success
        or parsed.partial
        or parsed.ast is None
        or parsed.ast.get("partial")
        or parsed.ast.get("regex_fallback")
    ):
        raise AssertionError("route-f6-oracle-001") from None
    return cast(dict[str, Any], parsed.ast)


def _events(context: AnalysisContext) -> tuple[tuple[object, ...], ...]:
    raw = context.metadata.get("analysis_incomplete", [])
    _require(isinstance(raw, list), 2)
    events: list[tuple[object, ...]] = []
    for value in raw:
        _require(isinstance(value, dict), 3)
        event = cast(dict[str, object], value)
        reason = event.get("reason")
        _require(event.get("component") == "route_detector", 4)
        _require(event.get("partial_results") is True, 5)
        if reason == "route_catalog_dynamic_mutation":
            _require(
                set(event)
                == {
                    "component",
                    "declaration_name",
                    "line",
                    "mutation_kind",
                    "partial_results",
                    "reason",
                },
                6,
            )
        elif reason == "route_static_resolution_budget_exhausted":
            _require(
                set(event) == {"component", "max_work", "partial_results", "reason", "work"},
                7,
            )
        else:
            _require(False, 8)
        events.append(
            (
                reason,
                event.get("declaration_name"),
                event.get("mutation_kind"),
                event.get("line"),
            )
        )
    return tuple(events)


def _finding_payload_hash(finding: Finding) -> str:
    payload = finding.model_dump(mode="json", exclude={"created_at", "id"})
    return _digest(payload)


def _expected_finding_payload(side: _Side, row: tuple[object, ...]) -> dict[str, object]:
    value, member, catalog_size, line, column, _payload_hash = row
    _require(isinstance(value, str) and value in _VALUE_HASHES, 11)
    _require(isinstance(member, str), 12)
    route_value = cast(str, value)
    sensitive = route_value == "/admin"
    tags = ["route", "client-route", "static-catalog", "route_catalog"]
    if sensitive:
        tags.extend(("sensitive-route", "sensitive"))
    return {
        "category": "endpoint",
        "cluster_id": None,
        "confidence": "medium",
        "correlation_ids": [],
        "description": f"static-catalog declared client route {route_value}",
        "evidence": {
            "ast_node_type": "Literal",
            "column": column,
            "end_column": None,
            "end_line": None,
            "file_hash": side.source_sha256.lower(),
            "file_url": _FILE_URL,
            "line": line,
            "original_column": None,
            "original_file_url": None,
            "original_line": None,
            "snippet": side.source,
            "snippet_lines": [1, len(side.source.splitlines())],
        },
        "extracted_value": route_value,
        "impact_score": 0.0,
        "likelihood_score": 0.0,
        "masked_value": None,
        "metadata": {
            "catalog_size": catalog_size,
            "chunk": None,
            "component": None,
            "declaration_name": "ROUTES",
            "framework": "static-catalog",
            "is_first_party": True,
            "kind": "route_catalog",
            "member_name": member,
            "parent_path": "",
            "raw_path": route_value,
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
        "title": f"Client Route: {route_value}",
        "value_hash": _VALUE_HASHES[route_value],
        "value_type": "client_route",
    }


def _terminal_projection(
    detector: RouteDetector,
    context: AnalysisContext,
    events: tuple[tuple[object, ...], ...],
) -> tuple[object, ...]:
    present = "analysis_incomplete" in context.metadata
    return (
        None if detector._active_catalog_work_state is None else "active",
        (present, events if present else None),
        tuple(sorted(detector._catalog_budget_failed_states)),
        tuple(sorted(detector._catalog_candidate_work.items())),
        events,
        tuple(tuple(fact) for fact in detector._catalog_dependency_facts),
        len(detector._catalog_local_evidence_stack),
        None if detector._catalog_pending_atomic_work_state is None else "pending",
        detector._catalog_dependency_replay,
        tuple(sorted(detector._reported_incomplete)),
        (detector._catalog_restage_without_work, detector._catalog_restage_work),
    )


def _observe(side: _Side) -> _Observation:
    ast = _parse_complete(side.source)
    file_hash = side.source_sha256.lower()
    context = AnalysisContext(
        file_url=_FILE_URL,
        file_hash=file_hash,
        source_content=side.source,
    )
    detector = RouteDetector()
    results = tuple(detector.match(build_ir(ast, _FILE_URL, file_hash), context))
    rows: list[tuple[object, ...]] = []
    for result in results:
        finding = detector.to_finding(result, context)
        rows.append(
            (
                result.extracted_value,
                str(result.metadata.get("member_name")),
                result.metadata.get("catalog_size"),
                result.line,
                result.column,
                _finding_payload_hash(finding),
            )
        )
    events = _events(context)
    facts = tuple(tuple(fact) for fact in detector._catalog_dependency_facts)
    return _Observation(
        finding_rows=tuple(sorted(rows)),
        route_pairs=tuple(sorted((cast(str, row[0]), cast(str, row[1])) for row in rows)),
        events=events,
        facts=facts,
        terminal=_terminal_projection(detector, context, events),
        work=detector._static_work,
    )


def _node_digest(side: _Side) -> str:
    stdin = _canonical_bytes({"source": side.source})
    _require(len(stdin) <= 512, 15)
    command = ["node", "-e", _WORKER]
    try:
        completed = subprocess.run(
            command,
            input=stdin,
            capture_output=True,
            check=False,
            timeout=5.0,
        )
    except (OSError, subprocess.SubprocessError):
        raise AssertionError("route-f6-oracle-018") from None
    try:
        stdout = completed.stdout.decode("ascii", errors="strict")
        stderr = completed.stderr.decode("ascii", errors="strict")
    except UnicodeDecodeError:
        raise AssertionError("route-f6-oracle-019") from None
    _require(completed.returncode == 0, 20)
    _require(stderr == "", 21)
    _require(len(completed.stdout) == 65, 22)
    digest = stdout[:-1]
    _require(
        stdout.endswith("\n")
        and len(digest) == 64
        and all(character in "0123456789ABCDEF" for character in digest),
        23,
    )
    return digest


def _summary(order: tuple[_Case, ...]) -> dict[str, object]:
    summary: dict[str, object] = {}
    for case in order:
        for side in case.sides:
            observation = _observe(side)
            summary[f"{case.internal_id}:{side.role}"] = {
                "events": [list(event) for event in observation.events],
                "facts": [list(fact) for fact in observation.facts],
                "findings": [list(row) for row in observation.finding_rows],
                "terminal": observation.terminal,
            }
    return summary


def _expected_summary() -> dict[str, object]:
    return {
        f"{case.internal_id}:{side.role}": {
            "events": [],
            "facts": [],
            "findings": [list(row) for row in side.finding_rows],
            "terminal": _EXPECTED_TERMINAL,
        }
        for case in _CASES
        for side in case.sides
    }


@pytest.mark.parametrize("case", _CASES, ids=lambda case: case.pytest_id)
def test_native_semantics_and_detector_projection(case: _Case) -> None:
    verdicts: list[bool] = []
    for side in case.sides:
        node_digest = _node_digest(side)
        observation = _observe(side)
        verdicts.extend(
            (
                node_digest == side.record_sha256 == _RECORD_HASHES[side.record_code],
                observation.finding_rows == side.finding_rows,
                observation.events == (),
                observation.facts == (),
                observation.terminal == _EXPECTED_TERMINAL,
                0 <= observation.work <= 256,
            )
        )
    _require(len(verdicts) == 12 and all(verdicts), 25)


def test_authority_manifest_hashes() -> None:
    _require(len(_CASES) == 12, 26)
    _require([case.pytest_id for case in _CASES] == [f"case-{i:02d}" for i in range(12)], 27)
    _require(len({case.internal_id for case in _CASES}) == 12, 28)
    _require(len(_CASES_JSON.encode("ascii")) == 12317, 29)
    _require(
        sha256(_CASES_JSON.encode("ascii")).hexdigest().upper()
        == "6B3DBAA2EAAD62D9666639594FFDDE1A5779A636401FB7E51524653CB2D8BAF5",
        30,
    )
    _require(len(_WORKER.encode("ascii")) == 599, 31)
    _require(sha256(_WORKER.encode("ascii")).hexdigest().upper() == _WORKER_SHA256, 32)

    sides = tuple(side for case in _CASES for side in case.sides)
    _require(len(sides) == 24, 33)
    _require(max(side.source_bytes for side in sides) == 176, 34)
    _require(sum(side.role == "P" for side in sides) == 12, 35)
    _require(sum(side.role == "C" for side in sides) == 12, 36)
    for side in sides:
        encoded = side.source.encode("ascii")
        _require(len(encoded) == side.source_bytes <= 176, 37)
        _require("\r" not in side.source and not side.source.endswith("\n"), 38)
        _require(sha256(encoded).hexdigest().upper() == side.source_sha256, 39)
        _require(side.record_sha256 == _RECORD_HASHES[side.record_code], 40)
        _require(_digest(_NATIVE_RECORDS[side.record_code]) == side.record_sha256, 41)
        _require(len(_canonical_bytes({"source": side.source})) <= 512, 42)
        for row in side.finding_rows:
            _require(len(row) == 6, 43)
            _require(_digest(_expected_finding_payload(side, row)) == row[5], 44)
    _require(sum(len(side.finding_rows) for side in sides) == 34, 45)


def test_corrected_forward_repeat_reverse_invariance() -> None:
    forward = _summary(_CASES)
    repeated = _summary(_CASES)
    reverse = _summary(tuple(reversed(_CASES)))
    _require(forward == repeated == reverse == _expected_summary(), 46)


def test_clean_repeated_detector_state() -> None:
    observations = tuple(_observe(side) for case in _CASES for side in case.sides)
    repeated = tuple(_observe(side) for case in _CASES for side in case.sides)
    _require(len(observations) == 24 and observations == repeated, 47)
    _require(
        all(
            observation.events == ()
            and observation.facts == ()
            and observation.terminal == _EXPECTED_TERMINAL
            and 0 <= observation.work <= 256
            for observation in observations
        ),
        48,
    )


_ROLLBACK_SOURCE = 'const ROUTES={};\nObject.assign(ROUTES,{Admin:"/admin"});'
_ROLLBACK_SOURCE_SHA256 = "D9FAE05211806A4352D0E524823BBEF4C69A41B013A16064F65ECC8B562E3292"
_STATE_FIELDS = (
    "atomic_inventory",
    "atomic_inventory_valid",
    "binding",
    "confidence",
    "declaration_name",
    "execution_owner",
    "framework",
    "integrity",
    "kind",
    "member_configurable",
    "member_enumerable",
    "member_getters",
    "member_kinds",
    "member_setters",
    "member_writable",
    "members",
    "semantic_admitted",
    "semantic_object",
    "sequence_like",
    "sequence_members",
    "static_configurable",
    "static_enumerable",
    "static_present",
    "static_writable",
    "whole_state",
)


def _freeze(value: object) -> object:
    if value is None or isinstance(value, (bool, int, float, str)):
        return value
    if isinstance(value, Enum) and isinstance(value.value, str):
        return value.value
    if isinstance(value, route_module._RouteCatalogState):
        return ["state", list(value.binding)]
    if isinstance(value, route_module._RouteCatalogBudgetTransaction):
        return [
            "transaction",
            list(value.state_binding),
            sorted(value.call_ids),
        ]
    if isinstance(value, route_module._RouteValueVersion):
        return [
            "version",
            value.order,
            value.exact,
            value.kind,
            value.runtime_owner,
            value.runtime_source_order,
            _freeze(value.source),
            _freeze(value.value),
        ]
    if isinstance(value, dict):
        rows = [[_freeze(key), _freeze(child)] for key, child in value.items()]
        return sorted(rows, key=_canonical_bytes)
    if isinstance(value, (list, tuple)):
        return [_freeze(child) for child in value]
    if isinstance(value, (set, frozenset)):
        return sorted((_freeze(child) for child in value), key=_canonical_bytes)
    raise AssertionError("route-f6-oracle-061") from None


def _member_node(value: object) -> object:
    if value is None:
        return None
    _require(isinstance(value, dict), 62)
    node = cast(dict[str, object], value)
    marker = node.get("value")
    if marker is None:
        marker = node.get("name")
    return [node.get("type"), marker]


def _state_projection(state: Any) -> tuple[object, ...]:
    projection = (
        state.atomic_inventory,
        state.atomic_inventory_valid,
        list(state.binding),
        state.confidence.value,
        state.declaration_name,
        state.execution_owner,
        state.framework,
        state.integrity,
        state.kind,
        dict(sorted(state.member_configurable.items())),
        dict(sorted(state.member_enumerable.items())),
        {name: _member_node(value) for name, value in sorted(state.member_getters.items())},
        dict(sorted(state.member_kinds.items())),
        {name: _member_node(value) for name, value in sorted(state.member_setters.items())},
        dict(sorted(state.member_writable.items())),
        {name: _member_node(value) for name, value in sorted(state.members.items())},
        state.semantic_admitted,
        state.semantic_object,
        state.sequence_like,
        list(state.sequence_members),
        state.static_configurable,
        state.static_enumerable,
        state.static_present,
        state.static_writable,
        state.whole_state,
    )
    _require(len(projection) == len(_STATE_FIELDS) == 25, 63)
    return projection


def _state_labels(
    states: dict[tuple[int, str], Any],
    state_order: list[Any],
) -> dict[int, str]:
    labels: dict[int, str] = {}
    for state in (*state_order, *(states[key] for key in sorted(states))):
        labels.setdefault(id(state), f"S{len(labels)}")
    return labels


def _graph_projection(
    states: dict[tuple[int, str], Any],
    aliases: dict[tuple[int, str], tuple[int, str]],
    state_order: list[Any],
) -> dict[str, object]:
    labels = _state_labels(states, state_order)
    return {
        "aliases": [[list(key), list(value)] for key, value in sorted(aliases.items())],
        "order": [labels[id(state)] for state in state_order],
        "states": [[list(binding), labels[id(state)]] for binding, state in sorted(states.items())],
        "values": {
            label: _state_projection(state)
            for state_id, label in labels.items()
            for state in (*state_order, *states.values())
            if id(state) == state_id
        },
    }


def _state_name(state: object | None, labels: dict[int, str]) -> str | None:
    if state is None:
        return None
    return labels.get(id(state), "FOREIGN")


def _sidecar_projection(
    detector: RouteDetector,
    context: AnalysisContext,
    labels: dict[int, str],
) -> tuple[object, ...]:
    raw_events = context.metadata.get("analysis_incomplete")
    candidate_work = sorted(
        (labels.get(state_id, "FOREIGN"), work)
        for state_id, work in detector._catalog_candidate_work.items()
    )
    candidate_transactions = sorted(
        (
            labels.get(state_id, "FOREIGN"),
            list(transaction.state_binding),
            sorted(transaction.call_ids),
        )
        for state_id, transaction in detector._catalog_candidate_transactions.items()
    )
    projection = (
        detector._static_work,
        detector._catalog_budget_observed_work,
        _freeze(detector._catalog_dependency_facts),
        sorted(detector._reported_incomplete),
        ("analysis_incomplete" in context.metadata, _freeze(raw_events)),
        candidate_work,
        candidate_transactions,
        sorted(
            labels.get(state_id, "FOREIGN") for state_id in detector._catalog_budget_failed_states
        ),
        _state_name(detector._catalog_pending_atomic_work_state, labels),
        _state_name(detector._active_catalog_work_state, labels),
        detector._catalog_dependency_replay,
        detector._catalog_restage_without_work,
        detector._catalog_restage_work,
        _freeze(detector._binding_versions),
        _freeze(detector._member_versions),
        _freeze(detector._member_version_source_ids),
        _freeze(detector._member_version_names),
        detector._member_version_index_source_id,
        detector._member_version_epoch,
        detector._member_version_index_epoch,
        _freeze(detector._member_version_flat),
        _freeze(detector._member_version_flat_orders),
        [[name, _freeze(getattr(detector, name))] for name in _CACHE_NAMES],
        _freeze(detector._catalog_descriptor_field_work_charged),
        _freeze(detector._catalog_published_accessor_executions),
        _freeze(detector._catalog_proxy_target_mutations),
        _freeze(detector._catalog_interpreted_callable_owners),
        len(detector._catalog_local_evidence_stack),
    )
    _require(len(projection) == 28, 64)
    return projection


def _bookkeeping_projection(
    detector: RouteDetector,
    call: dict[str, Any],
) -> tuple[object, ...]:
    calls = [
        "CALL" if call_id == id(call) else "FOREIGN"
        for call_id in sorted(detector._catalog_rolled_back_bulk_calls)
    ]
    return (
        "epoch",
        detector._catalog_budget_rollback_epoch,
        "calls",
        calls,
        "bindings",
        [list(binding) for binding in sorted(detector._catalog_rolled_back_state_bindings)],
    )


def _seed_state() -> Any:
    state = route_module._RouteCatalogState((0, "ROUTES"), "ROUTES", 0)
    home = {"type": "Literal", "value": "/home"}
    state.atomic_inventory = True
    state.atomic_inventory_valid = True
    state.member_configurable = {"Home": True}
    state.member_enumerable = {"Home": True}
    state.member_getters = {"Home": None}
    state.member_kinds = {"Home": "data"}
    state.member_setters = {"Home": None}
    state.member_writable = {"Home": True}
    state.members = {"Home": home}
    state.static_present = True
    state.whole_state = "container"
    return state


def _mutate_state(state: Any) -> None:
    opaque = {"type": "FunctionExpression", "name": "OPAQUE_LEAK"}
    state.atomic_inventory = False
    state.atomic_inventory_valid = False
    state.binding = (9, "LEAK")
    state.confidence = route_module.Confidence.HIGH
    state.declaration_name = "LEAK"
    state.execution_owner = 9
    state.framework = "leak"
    state.integrity = "frozen"
    state.kind = "leak"
    state.member_configurable = {"Admin": False}
    state.member_enumerable = {"Admin": False}
    state.member_getters = {"Admin": opaque}
    state.member_kinds = {"Admin": "accessor"}
    state.member_setters = {"Admin": opaque}
    state.member_writable = {"Admin": False}
    state.members = {"Admin": {"type": "Literal", "value": "/leak"}}
    state.semantic_admitted = True
    state.semantic_object = True
    state.sequence_like = True
    state.sequence_members = ["Admin"]
    state.static_configurable = False
    state.static_enumerable = False
    state.static_present = False
    state.static_writable = False
    state.whole_state = "dynamic"


def _seed_version_sidecars(detector: RouteDetector, label: str, order: int) -> None:
    node = {"type": "Literal", "value": label}
    binding = (order, label)
    version = route_module._RouteValueVersion(
        order,
        node,
        exact=False,
        source=node,
        kind="opaque",
        runtime_owner=order,
        runtime_source_order=order,
    )
    detector._binding_versions[binding] = [version]
    detector._member_versions[(binding, label)] = [version]
    detector._member_version_source_ids[binding] = {order}
    detector._member_version_names[binding] = {label: None}
    detector._member_version_index_source_id = order
    detector._member_version_epoch = order
    detector._member_version_index_epoch = order
    detector._member_version_flat[binding] = [(label, version)]
    detector._member_version_flat_orders[binding] = [order]
    for index, name in enumerate(_CACHE_NAMES):
        cast(dict[object, object], getattr(detector, name))[(label, index)] = (label, index)
    detector._catalog_descriptor_field_work_charged.add(order)
    detector._catalog_published_accessor_executions.add((order, label))
    detector._catalog_proxy_target_mutations[order] = [(order, order, label, label, None)]
    detector._catalog_interpreted_callable_owners.add(order)


def _pollute_sidecars(
    detector: RouteDetector,
    context: AnalysisContext,
    state: Any,
    *,
    work: int,
    label: str,
) -> None:
    detector._static_work = work
    detector._catalog_budget_observed_work = work
    detector._catalog_dependency_facts.append((label, "opaque", work))
    detector._publish_incomplete(
        "route_catalog_dynamic_mutation",
        {"declaration_name": label, "mutation_kind": "opaque", "line": work},
    )
    detector._catalog_candidate_work[id(state)] = work
    detector._catalog_budget_failed_states.add(id(state))
    detector._catalog_pending_atomic_work_state = state
    detector._active_catalog_work_state = state
    detector._catalog_dependency_replay = True
    detector._catalog_restage_without_work = True
    detector._catalog_restage_work = work
    _seed_version_sidecars(detector, label, work)
    detector._begin_catalog_local_evidence()
    _require("analysis_incomplete" in context.metadata, 65)


def _prepare_rollback() -> tuple[
    RouteDetector,
    AnalysisContext,
    dict[str, Any],
    dict[tuple[int, str], Any],
    dict[tuple[int, str], tuple[int, str]],
    list[Any],
]:
    _require(len(_ROLLBACK_SOURCE.encode("ascii")) == 56, 66)
    _require(
        sha256(_ROLLBACK_SOURCE.encode("ascii")).hexdigest().upper() == _ROLLBACK_SOURCE_SHA256, 67
    )
    ast = _parse_complete(_ROLLBACK_SOURCE)
    detector = RouteDetector()
    context = AnalysisContext(
        file_url=_FILE_URL,
        file_hash=_ROLLBACK_SOURCE_SHA256.lower(),
        source_content=_ROLLBACK_SOURCE,
    )
    detector._context = context
    detector._build_route_scopes(ast)
    stack: list[object] = [ast]
    nodes: list[dict[str, Any]] = []
    while stack:
        value = stack.pop()
        if isinstance(value, dict):
            node = cast(dict[str, Any], value)
            nodes.append(node)
            stack.extend(reversed(tuple(node.values())))
        elif isinstance(value, list):
            stack.extend(reversed(value))
    calls = [
        node
        for node in nodes
        if node.get("type") == "CallExpression"
        and isinstance(node.get("callee"), dict)
        and cast(dict[str, object], node["callee"]).get("type") == "MemberExpression"
    ]
    _require(len(calls) == 1, 68)
    state = _seed_state()
    states = {(0, "ROUTES"): state}
    aliases = {(0, "ALIAS"): (0, "ROUTES")}
    state_order = [state]
    return detector, context, calls[0], states, aliases, state_order


def _mutate_graph(
    states: dict[tuple[int, str], Any],
    aliases: dict[tuple[int, str], tuple[int, str]],
    state_order: list[Any],
) -> None:
    original = states[(0, "ROUTES")]
    _mutate_state(original)
    leak = route_module._RouteCatalogState((9, "LEAK"), "LEAK", 9)
    _mutate_state(leak)
    states[(9, "LEAK")] = leak
    aliases[(9, "LEAK_ALIAS")] = (9, "LEAK")
    state_order.insert(0, leak)


def _snapshot(
    detector: RouteDetector,
    context: AnalysisContext,
    states: dict[tuple[int, str], Any],
    aliases: dict[tuple[int, str], tuple[int, str]],
    state_order: list[Any],
) -> tuple[object, object]:
    labels = _state_labels(states, state_order)
    return (
        _graph_projection(states, aliases, state_order),
        _sidecar_projection(detector, context, labels),
    )


def _exercise_direct_lifo_restore() -> bool:
    detector, context, call, states, aliases, state_order = _prepare_rollback()
    baseline = _snapshot(detector, context, states, aliases, state_order)
    outer = route_module._RouteCatalogBudgetTransaction(detector, (0, "ROUTES"))
    _pollute_sidecars(detector, context, states[(0, "ROUTES")], work=2, label="OUTER")
    outer_snapshot = _snapshot(detector, context, states, aliases, state_order)
    inner = route_module._RouteCatalogBudgetTransaction(detector, (0, "ROUTES"))
    _pollute_sidecars(detector, context, states[(0, "ROUTES")], work=3, label="INNER")
    inner.restore(detector)
    inner_ok = _snapshot(detector, context, states, aliases, state_order) == outer_snapshot
    outer.restore(detector)
    outer_ok = _snapshot(detector, context, states, aliases, state_order) == baseline
    bookkeeping_ok = _bookkeeping_projection(detector, call) == (
        "epoch",
        0,
        "calls",
        [],
        "bindings",
        [],
    )
    return inner_ok and outer_ok and bookkeeping_ok


def test_exception_and_nested_restore_authority(monkeypatch: pytest.MonkeyPatch) -> None:
    detector, context, call, states, aliases, state_order = _prepare_rollback()
    baseline = _snapshot(detector, context, states, aliases, state_order)

    def injected(
        owner: RouteDetector,
        _call: dict[str, Any],
        active_states: dict[tuple[int, str], Any],
        active_aliases: dict[tuple[int, str], tuple[int, str]],
        active_order: list[Any],
    ) -> bool:
        state = active_states[(0, "ROUTES")]
        _pollute_sidecars(owner, context, state, work=77, label="LEAK")
        _mutate_graph(active_states, active_aliases, active_order)
        raise RuntimeError("opaque-rollback-sentinel")

    monkeypatch.setattr(RouteDetector, "_apply_catalog_bulk_call_impl", injected)
    caught = False
    try:
        detector._apply_catalog_bulk_call(call, states, aliases, state_order)
    except RuntimeError:
        caught = True
    after = _snapshot(detector, context, states, aliases, state_order)
    verdict = (
        caught
        and after == baseline
        and _bookkeeping_projection(detector, call)
        == ("epoch", 1, "calls", ["CALL"], "bindings", [[0, "ROUTES"]])
        and _exercise_direct_lifo_restore()
    )
    _require(verdict, 69)


def test_budget_rollback_authority(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    detector, context, call, states, aliases, state_order = _prepare_rollback()
    baseline_graph, baseline_sidecars = _snapshot(
        detector,
        context,
        states,
        aliases,
        state_order,
    )
    monkeypatch.setattr(route_module, "_MAX_ROUTE_STATIC_WORK", 7)

    def injected(
        owner: RouteDetector,
        active_call: dict[str, Any],
        active_states: dict[tuple[int, str], Any],
        active_aliases: dict[tuple[int, str], tuple[int, str]],
        active_order: list[Any],
    ) -> bool:
        state = active_states[(0, "ROUTES")]
        pending = route_module._RouteCatalogBudgetTransaction(owner, state.binding)
        pending.call_ids.add(id(active_call))
        owner._catalog_candidate_transactions[id(state)] = pending
        _pollute_sidecars(owner, context, state, work=8, label="BUDGET")
        owner._catalog_candidate_transactions[id(state)] = pending
        _mutate_graph(active_states, active_aliases, active_order)
        return True

    monkeypatch.setattr(RouteDetector, "_apply_catalog_bulk_call_impl", injected)
    returned = detector._apply_catalog_bulk_call(call, states, aliases, state_order)
    state = states[(0, "ROUTES")]
    labels = _state_labels(states, state_order)
    expected_graph = deepcopy(baseline_graph)
    cast(dict[str, tuple[object, ...]], cast(dict[str, object], expected_graph)["values"])["S0"] = (
        tuple(
            False if index == 1 else value
            for index, value in enumerate(
                cast(
                    dict[str, tuple[object, ...]], cast(dict[str, object], baseline_graph)["values"]
                )["S0"]
            )
        )
    )
    expected_sidecars = list(cast(tuple[object, ...], baseline_sidecars))
    expected_sidecars[1] = 8
    expected_sidecars[3] = ["route_static_resolution_budget_exhausted"]
    expected_sidecars[4] = (
        True,
        _freeze(
            [
                {
                    "component": "route_detector",
                    "max_work": 7,
                    "partial_results": True,
                    "reason": "route_static_resolution_budget_exhausted",
                    "work": 8,
                }
            ]
        ),
    )
    expected_sidecars[7] = ["S0"]
    actual = (
        _graph_projection(states, aliases, state_order),
        _sidecar_projection(detector, context, labels),
    )
    expected = (expected_graph, tuple(expected_sidecars))
    verdict = (
        returned
        and state.atomic_inventory
        and not state.atomic_inventory_valid
        and actual == expected
        and _bookkeeping_projection(detector, call)
        == ("epoch", 1, "calls", ["CALL"], "bindings", [[0, "ROUTES"]])
    )
    _require(verdict, 70)
