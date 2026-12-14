"""Every statically decodable carrier discloses the credential it hides.

Four carriers can hold a credential that the scanner can decode without running the bundle: a
base64 string literal, `atob` matched by a provider pattern, `atob` left as an entropy residual,
and a decoder the scanner only assumed (`atob` or `Buffer.from(..., "base64")`). This module pins
the one rule that spans all of them -- an operator reads the credential -- and the reason the two
groups express it differently.

The three transform lanes covered here keep the encoded literal as `extracted_value`, because it
anchors finding identity and the source provenance that `source_redaction_authority` edits, and
report the credential in `decoded_credential` beside it.

The base64 string literal instead reports the credential as its own value -- the detector matched
the plaintext and the rule holds no identity contract on that field. It is pinned in
`tests/test_rules/test_base64_rescan.py`; the carriers below are `atob`/`Buffer.from` arguments,
which the rescan leaves to their own lanes (F04 §8).
"""

from __future__ import annotations

import base64
import json

import pytest

from bundleInspector.config import Config
from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.engine import RuleEngine
from bundleInspector.storage.models import Finding

_AWS = "AKIAABCDEFGHIJKLMNOP"
_AWS_B64 = base64.b64encode(_AWS.encode("ascii")).decode("ascii")
_JSON_PAYLOAD = json.dumps({"key": _AWS})
_JSON_B64 = base64.b64encode(_JSON_PAYLOAD.encode("ascii")).decode("ascii")


def _findings(source: str) -> list[Finding]:
    parsed = parse_js(source)
    assert parsed.success and parsed.ast is not None
    ir = build_ir(parsed.ast, "https://app.example/main.js", "deadbeef")
    engine = RuleEngine(Config().rules)
    engine.register_defaults()
    return list(
        engine.analyze(
            ir,
            AnalysisContext(
                file_url="https://app.example/main.js",
                file_hash="deadbeef",
                source_content=source,
            ),
        )
    )


def _transformed(findings: list[Finding]) -> list[Finding]:
    return [f for f in findings if f.metadata.get("static_transform")]


@pytest.mark.parametrize(
    ("source", "transform"),
    [
        (f'const c=atob("{_AWS_B64}");', "atob"),
        (f'const c=Buffer.from("{_AWS_B64}","base64").toString();', "buffer_base64"),
        (f'const c=Buffer.from("{_AWS_B64}","base64url").toString();', "buffer_base64"),
    ],
)
def test_every_transform_lane_keeps_the_literal_and_discloses_the_credential(
    source: str, transform: str
) -> None:
    transformed = _transformed(_findings(source))
    assert transformed, "the carrier produced no transformed finding"
    for finding in transformed:
        assert finding.metadata["static_transform"] == transform
        # Two halves of one contract: the anchor is unchanged, and the credential is readable.
        assert finding.extracted_value == _AWS_B64
        assert finding.metadata["decoded_credential"] == _AWS
        assert _AWS in json.dumps(finding.model_dump(mode="json"))


def test_a_credential_embedded_in_a_decoded_payload_is_disclosed_alone() -> None:
    transformed = _transformed(_findings(f'const c=atob("{_JSON_B64}");'))
    assert transformed

    for finding in transformed:
        assert finding.metadata["decoded_credential"] == _AWS
        # Narrower than the literal it replaces: the JSON around the credential is not published,
        # and neither is the base64 of that JSON beyond the anchor itself.
        assert _JSON_PAYLOAD not in json.dumps(
            {k: v for k, v in finding.metadata.items() if k != "decoded_credential"}
        )


def test_the_decoding_internals_stay_out_of_the_reported_finding() -> None:
    for finding in _transformed(_findings(f'const c=atob("{_AWS_B64}");')):
        serialized = json.dumps(finding.model_dump(mode="json"))
        # Disclosing the credential is not a licence to republish the decoder's working state.
        assert "analysis_value" not in serialized
        assert '"decoded_value":' not in serialized
