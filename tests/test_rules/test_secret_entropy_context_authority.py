"""Entropy confidence requires a semantic credential slot, not nearby words."""

from __future__ import annotations

import base64
import hashlib
import json

import pytest

from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.detectors.secrets import SecretDetector
from bundleInspector.rules.engine import RuleEngine
from bundleInspector.storage.models import Confidence
from tests.fixtures.fake_secrets import FAKE_AWS_ACCESS_KEY

# Public reCAPTCHA test site key documented in Google's reCAPTCHA FAQ.
_PUBLIC_SITE_KEY = "6LeIxAcTAAAAAJcZVRqyHh71UMIEGNQ_MXjiZKhI"
_FAKE_SECRET = "aX9bY2cZmN4pQ7rT8sV1wU3xT5yS"


def _analyze(source: str, whole_engine: bool):
    parsed = parse_js(source)
    assert parsed.success and not parsed.partial and parsed.ast is not None
    file_hash = hashlib.sha256(source.encode()).hexdigest()
    ir = build_ir(parsed.ast, "entropy-authority.js", file_hash)
    context = AnalysisContext(ir.file_url, file_hash, source)
    if not whole_engine:
        return list(SecretDetector().match(ir, context))
    engine = RuleEngine()
    engine.register_defaults()
    return engine.analyze(ir, context)


@pytest.mark.parametrize("whole_engine", [False, True])
@pytest.mark.parametrize(
    "template",
    [
        "const values=[VALUE];",
        "const values=[VALUE,'token'];",
        "const values=['token',VALUE];",
        "const values=[VALUE];let token=0;",
        "let token=0;const values=[VALUE];",
        "const values=[VALUE /* secret */];",
        "consume(auth,VALUE);",
        "consume(VALUE,password);",
        "const config={sitekey:VALUE,token:0};",
        "const config={publicKey:VALUE,password:0};",
        "const values=[VALUE,'label'];",
    ],
)
def test_public_value_never_borrows_credential_authority(template, whole_engine):
    source = template.replace("VALUE", json.dumps(_PUBLIC_SITE_KEY))
    candidates = [
        row for row in _analyze(source, whole_engine)
        if row.extracted_value == _PUBLIC_SITE_KEY and row.value_type == "potential_secret"
    ]
    assert len(candidates) == 1
    assert candidates[0].confidence == Confidence.LOW
    assert candidates[0].metadata["downgrade_reason"] == "no_secret_context"


@pytest.mark.parametrize("whole_engine", [False, True])
@pytest.mark.parametrize(
    "template",
    [
        "const encryptionKey=VALUE;",
        "const config={encryptionKey:VALUE};",
        "const config={};config.encryptionKey=VALUE;",
        "const config={};config['encryptionKey']=VALUE;",
    ],
)
def test_exact_credential_slot_preserves_high_confidence(template, whole_engine):
    source = template.replace("VALUE", json.dumps(_FAKE_SECRET))
    candidates = [row for row in _analyze(source, whole_engine)
                  if row.extracted_value == _FAKE_SECRET]
    assert candidates
    assert any(row.confidence == Confidence.HIGH for row in candidates)
    assert all(row.metadata.get("downgrade_reason") != "no_secret_context"
               for row in candidates)


@pytest.mark.parametrize("whole_engine", [False, True])
def test_provider_format_does_not_require_credential_vocabulary(whole_engine):
    findings = _analyze(f"const ordinary={json.dumps(FAKE_AWS_ACCESS_KEY)};", whole_engine)
    assert any(row.value_type == "aws_access_key" and row.confidence == Confidence.HIGH
               for row in findings)


@pytest.mark.parametrize("whole_engine", [False, True])
@pytest.mark.parametrize(
    ("template", "expected"),
    [
        ("const credentialMaterial=atob(VALUE);", Confidence.HIGH),
        ("const config={credentialMaterial:atob(VALUE)};", Confidence.HIGH),
        ("const config={};config['credentialMaterial']=atob(VALUE);", Confidence.HIGH),
        ("const values=[atob(VALUE),'token'];", Confidence.LOW),
        ("const config={token:0,sitekey:atob(VALUE)};", Confidence.LOW),
        ("const config={};config[token]=atob(VALUE);", Confidence.LOW),
        ("consume(auth,atob(VALUE));", Confidence.LOW),
        ("const credentialMaterial=unknown(atob(VALUE));", Confidence.LOW),
        ("const token=0;const ordinary=atob(VALUE);", Confidence.LOW),
    ],
)
def test_transformed_entropy_uses_the_exact_result_slot(template, expected, whole_engine):
    encoded = base64.b64encode(_FAKE_SECRET.encode()).decode()
    findings = _analyze(template.replace("VALUE", json.dumps(encoded)), whole_engine)
    candidates = [row for row in findings if row.extracted_value == encoded
                  and row.value_type == "potential_secret"
                  and row.metadata.get("static_transform") == "atob"]
    assert len(candidates) == 1
    assert candidates[0].confidence == expected


def test_incomplete_slot_lookup_does_not_grant_credential_confidence(monkeypatch):
    source = 'const credentialMaterial=atob("YQ==");'
    root = parse_js(source).ast
    assert root is not None
    call = root["body"][0]["declarations"][0]["init"]
    wanted = frozenset({tuple(call["range"])})
    assert SecretDetector._exact_credential_slot_ranges(root, wanted) == wanted
    monkeypatch.setattr(SecretDetector, "_MAX_CREDENTIAL_SLOT_WORK", 1)
    assert SecretDetector._exact_credential_slot_ranges(root, wanted) == frozenset()


def test_cyclic_ast_does_not_grant_credential_confidence():
    root = parse_js('const credentialMaterial=atob("YQ==");').ast
    assert root is not None
    call = root["body"][0]["declarations"][0]["init"]
    root["cycle"] = root
    assert SecretDetector._exact_credential_slot_ranges(
        root, frozenset({tuple(call["range"])})
    ) == frozenset()
