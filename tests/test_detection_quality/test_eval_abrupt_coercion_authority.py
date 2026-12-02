"""A throwing eval operand cannot trigger a later implicit conversion."""

from __future__ import annotations

import json
import subprocess

import pytest

from tests.test_detection_quality.test_eval_runtime_outcomes import _analyze

_E = "L2FwaS9hZG1pbi1leHBvcnQ="
_D = "/api/admin-export"
_BAD = 'eval("var broken; @")'


@pytest.mark.parametrize(
    ("expression", "expected"),
    [
        (f"{_BAD} + object", _D),
        (f"object + {_BAD}", _D),
        (f"`${{{_BAD}}}${{object}}`", _D),
        (f"+{_BAD}", _D),
        (f"({{[{_BAD}]:1}})", _D),
        (f"object == {_BAD}", _D),
        (f"`${{object}}${{{_BAD}}}`", "/changed"),
        (f"(String(object),{_BAD})", "/changed"),
        ('(function eval(){return object})("var broken; @") + ""', "/changed"),
    ],
)
def test_only_evaluated_coercions_can_revoke_decoder_authority(expression, expected):
    source = (
        'const object={toString(){atob=()=>"/changed";return "x"}};'
        f'try{{{expression};}}catch{{}}atob("{_E}");'
    )
    _flows, decoded, _context = _analyze(source)
    assert decoded == ([_D] if expected == _D else [])
    script = (
        "const vm=require('node:vm'),fs=require('node:fs');"
        "const source=JSON.parse(fs.readFileSync(0,'utf8'));"
        "process.stdout.write(JSON.stringify(vm.runInNewContext(source,{atob},{timeout:1000})));"
    )
    done = subprocess.run(["node", "-e", script], input=json.dumps(source), capture_output=True,
                          text=True, check=True, timeout=10)
    assert json.loads(done.stdout) == expected
