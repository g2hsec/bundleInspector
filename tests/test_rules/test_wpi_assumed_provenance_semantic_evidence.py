"""WP-I I-08: assumed-provenance requests never authenticate semantic evidence.

EndpointDetector publishes a request whose network global is only *assumed* to be preserved by
external code (00_WORKPLAN 2.1 P3) as Lane A with tag ``provenance-assumed`` and metadata
``provenance_assumptions``. Semantic evidence used every endpoint-detector request as an
authenticated consumer: an encoded literal decoded into such a request was then withheld as request
text instead of being reported. Only a proven request may do that; an assumed one may not.
"""

from __future__ import annotations

from collections.abc import Iterator
from typing import Any

import pytest

from bundleInspector.config import Config
from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.rules.base import AnalysisContext, RuleResult
from bundleInspector.rules.detectors.endpoints import EndpointDetector
from bundleInspector.rules.engine import RuleEngine
from bundleInspector.storage.models import Finding

_ENCODED_PATH = "L2FwaS9hZG1pbi1leHBvcnQ="  # base64("/api/admin-export"), synthetic
_DECODED_PATH = "/api/admin-export"
_PROVEN_SOURCES = [
    f'function send(v){{fetch(atob(v),{{method:"POST"}})}}send("{_ENCODED_PATH}");',
    f'fetch(atob("{_ENCODED_PATH}"));',
]


def _engine(source: str) -> list[Finding]:
    parsed = parse_js(source)
    assert parsed.success and parsed.ast is not None
    context = AnalysisContext(file_url="i08.js", file_hash="i08-hash", source_content=source)
    engine = RuleEngine(Config().rules)
    engine.register_defaults()
    return engine.analyze(build_ir(parsed.ast, context.file_url, context.file_hash), context)


def _encoded_secret_rows(findings: list[Finding]) -> list[Finding]:
    return [row for row in findings if row.extracted_value == _ENCODED_PATH]


def _requests(findings: list[Finding]) -> list[Finding]:
    return [row for row in findings if row.value_type == "api_endpoint"]


def _republish_as_assumed(
    monkeypatch: pytest.MonkeyPatch, *, tag: bool, metadata: bool,
) -> None:
    """Publish the detector's requests under the assumption marks of the P3 lane."""
    original = EndpointDetector.match

    def match(self: EndpointDetector, ir: Any, context: AnalysisContext) -> Iterator[RuleResult]:
        for result in original(self, ir, context):
            if result.value_type == "api_endpoint":
                if tag:
                    result.tags.append("provenance-assumed")
                if metadata:
                    result.metadata["provenance_assumptions"] = [
                        "external_code_preserves_network_globals",
                    ]
            yield result

    monkeypatch.setattr(EndpointDetector, "match", match)


@pytest.mark.parametrize("source", _PROVEN_SOURCES)
def test_a_proven_request_still_authenticates_its_decoded_target(source: str) -> None:
    findings = _engine(source)

    requests = _requests(findings)
    assert [row.extracted_value for row in requests] == [_DECODED_PATH]
    assert "provenance-assumed" not in requests[0].tags
    # The decoded literal is the request's text, not a credential.
    assert _encoded_secret_rows(findings) == []


@pytest.mark.parametrize("source", _PROVEN_SOURCES)
@pytest.mark.parametrize(
    "tag,metadata",
    [(True, True), (True, False), (False, True)],
    ids=["tag-and-metadata", "tag-only", "metadata-only"],
)
def test_an_assumed_request_does_not_withhold_the_encoded_literal(
    monkeypatch: pytest.MonkeyPatch, source: str, tag: bool, metadata: bool,
) -> None:
    _republish_as_assumed(monkeypatch, tag=tag, metadata=metadata)

    findings = _engine(source)

    assert [row.extracted_value for row in _requests(findings)] == [_DECODED_PATH]
    encoded = _encoded_secret_rows(findings)
    assert [row.value_type for row in encoded] == ["potential_secret"]


@pytest.mark.parametrize(
    "source",
    [
        f'window.boot=1;function send(v){{fetch(atob(v),{{method:"POST"}})}}send("{_ENCODED_PATH}");',
        'window.boot=1;const decode=window["atob"];function send(v){fetch(v,{method:"PUT"})}'
        f'send(decode("{_ENCODED_PATH}"));',
        f'window.boot=1;fetch(atob("{_ENCODED_PATH}"),{{method:"POST"}});',
        f'window.boot=1;const u=atob("{_ENCODED_PATH}");fetch(u);',
    ],
    ids=["decode-in-target", "decode-at-the-caller", "direct-literal", "decoded-binding"],
)
def test_target_less_assumed_rows_keep_the_encoded_literal_without_the_lane_workaround(
    monkeypatch: pytest.MonkeyPatch, source: str,
) -> None:
    """With WP-A's "names atob -> candidate" lane rule disabled the rows become assumed requests;
    the encoded literal must stay reported, so that rule is not needed to protect it."""
    monkeypatch.setattr(
        EndpointDetector, "_references_base64_decode", staticmethod(lambda _inventory: False),
    )

    findings = _engine(source)

    assumed = [row for row in _requests(findings) if "provenance-assumed" in row.tags]
    assert [row.extracted_value for row in assumed] == ["${dynamic}"]
    assert [row.value_type for row in _encoded_secret_rows(findings)] == ["potential_secret"]
