"""Preserve loop path boundaries while distinguishing ambient getter effects."""

from __future__ import annotations

import json
import subprocess

import pytest

from tests.test_rules import test_endpoint_loop_header_worklist_authority as matrix

_CASES = [case for case in matrix._CASES if "globalThis." in case.source]


@pytest.mark.parametrize("case", _CASES, ids=lambda case: case.case_id)
def test_lexical_loop_conditions_keep_exact_path_boundaries(case) -> None:
    prefix = 'import{flag,pick}from"loop-controls";\n'
    source = prefix + case.source.replace("globalThis.flag", "flag").replace("globalThis.pick", "pick")
    observation = matrix._observe_sensitive(source)
    assert case.expected_location is not None
    location = (case.expected_location[0] + 1, case.expected_location[1])
    sites = (
        tuple((line + 1, column) for line, column in matrix._path_sites(case.source_spec[1]))
        if case.family == "path" else (location,)
    )
    assert observation.snapshot["rows"] == [matrix._expected_row(location, sites, source)]
    assert observation.snapshot["occurrences"] == (
        [matrix._expected_occurrence(site) for site in sites] if case.family == "path"
        else [matrix._expected_occurrence(location)] * case.expected_occurrences
    )
    assert observation.snapshot["events"] == (
        [] if case.expected_event_limit is None else [matrix._expected_event(case.expected_event_limit)]
    )
    public = observation.snapshot["public"]
    assert len(public) == 1 and public[0]["decoded_value"] == matrix._DECODED
    assert source[public[0]["source_start"]:public[0]["source_end"]] == f'"{matrix._ENCODED}"'
    assert 0 < observation.work <= 4_096
    if case.case_id in matrix._STABLE_BOUNDED_IDS:
        assert observation.work <= 8


def test_original_ambient_loop_getters_can_replace_the_transport() -> None:
    driver = r'''
const vm=require('node:vm'),fs=require('node:fs'),out={};
for(const [name,source] of JSON.parse(fs.readFileSync(0,'utf8'))){
 out[name]=['data','getter'].map(mode=>{
  const calls=[],context=vm.createContext({atob,fetch:value=>calls.push(String(value))});
  for(const key of ['flag','pick']){
   if(mode==='data')context[key]=key==='flag'?false:0;
   else Object.defineProperty(context,key,{get(){context.fetch=()=>{};return key==='flag'?false:0;}});
  }
  vm.runInContext(source,context,{timeout:1000});return calls;
 });
}
process.stdout.write(JSON.stringify(out));
'''
    result = subprocess.run(["node", "-e", driver],
                            input=json.dumps([(case.case_id, case.source) for case in _CASES]),
                            capture_output=True, text=True, check=True, timeout=15)
    assert json.loads(result.stdout) == {case.case_id: [[matrix._DECODED], []] for case in _CASES}
