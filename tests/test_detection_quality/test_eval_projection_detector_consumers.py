"""Registered nested facts reach detectors without whole-literal ownership grants."""

from __future__ import annotations

import base64
import hashlib
import json

import pytest

from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.detectors.flags import FlagDetector
from bundleInspector.rules.detectors.secrets import SecretDetector

AWS_KEY = "AKIAABCDEFGHIJKLMNOP"


def _source(value: str, form: str = "eval") -> tuple[str, str]:
    encoded = base64.b64encode(value.encode("ascii")).decode("ascii")
    program = f'atob("{encoded}")'
    return f"{form}({json.dumps(program)});", encoded


def _inputs(source: str):
    parsed = parse_js(source)
    assert parsed.success and not parsed.partial and parsed.ast is not None
    file_hash = hashlib.sha256(source.encode()).hexdigest()
    ir = build_ir(parsed.ast, "nested-consumer.js", file_hash)
    return ir, AnalysisContext(
        file_url=ir.file_url, file_hash=file_hash, source_content=source,
    )


def _transformed(rule, ir, context):
    return [result for result in rule.match(ir, context)
            if result.metadata.get("static_transform") == "atob"]


@pytest.mark.parametrize("form", ["eval", "(0,eval)", "eval?."])
def test_nested_provider_secret_uses_encoded_original_source(form: str) -> None:
    source, encoded = _source(AWS_KEY, form)
    ir, context = _inputs(source)
    results = _transformed(SecretDetector(), ir, context)
    assert [(result.extracted_value, result.value_type) for result in results] == [
        (encoded, "aws_access_key"),
    ]
    provenance = results[0].metadata["decoded_source_provenance"]
    assert provenance["file_hash"] == ir.file_hash
    spans = provenance["source_spans"]
    assert spans[0]["value_start"] == 0
    assert spans[-1]["value_end"] == len(encoded)
    assert "Eval" not in repr(results[0].metadata)


@pytest.mark.parametrize(
    ("name", "expected"), [("feature_flag_new_checkout", True), ("toggle", False)],
)
def test_nested_flag_requires_qualified_witness_for_ambiguous_name(name: str, expected: bool) -> None:
    source, encoded = _source(name)
    ir, context = _inputs(source)
    results = _transformed(FlagDetector(), ir, context)
    assert [result.extracted_value for result in results] == ([encoded] if expected else [])


def test_shadowed_decoder_does_not_create_transformed_secret() -> None:
    source, _ = _source(AWS_KEY)
    ir, context = _inputs("const atob=value=>value;" + source)
    assert _transformed(SecretDetector(), ir, context) == []


def test_nested_provider_does_not_suppress_separate_raw_credential() -> None:
    source, encoded = _source(AWS_KEY)
    ir, context = _inputs(source + f'const credential="{AWS_KEY}";')
    results = list(SecretDetector().match(ir, context))
    assert any(result.extracted_value == encoded
               and result.metadata.get("static_transform") == "atob" for result in results)
    assert any(result.extracted_value == AWS_KEY
               and result.metadata.get("static_transform") is None for result in results)


def test_equal_nested_provider_values_keep_distinct_source_slices() -> None:
    encoded = base64.b64encode(AWS_KEY.encode("ascii")).decode("ascii")
    program = f'atob("{encoded}");atob("{encoded}")'
    ir, context = _inputs(f"eval({json.dumps(program)});")
    results = _transformed(SecretDetector(), ir, context)
    assert [result.extracted_value for result in results] == [encoded, encoded]
    starts = [result.metadata["decoded_source_provenance"]["source_spans"][0]["source_start"]
              for result in results]
    assert len(set(starts)) == 2


def test_nested_consumers_reuse_cache_without_changing_results_or_rule_order() -> None:
    source, _ = _source("feature_flag_new_checkout")
    ir, context = _inputs(source)
    first = list(FlagDetector().match(ir, context))
    list(SecretDetector().match(ir, context))
    second = list(FlagDetector().match(ir, context))
    other_ir, other_context = _inputs(source)
    list(SecretDetector().match(other_ir, other_context))
    reversed_results = list(FlagDetector().match(other_ir, other_context))
    assert first == second == reversed_results
