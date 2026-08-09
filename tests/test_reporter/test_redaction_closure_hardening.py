"""Exact credential syntax and request-contract projection closure regressions."""

from __future__ import annotations

from collections.abc import Callable
from time import perf_counter

import pytest

from bundleInspector.mcp_server.privileged.projector import PrivilegedAnalysisProjector
from bundleInspector.mcp_server.privileged.redact import redact_source_slice_bytes
from bundleInspector.parser.js_string_codec import (
    MAX_JS_LITERAL_PROVENANCE_SPANS,
    MAX_JS_LITERAL_SOURCE_CHARACTERS,
)
from bundleInspector.reporter.dashboard_reporter import DashboardReporter
from bundleInspector.reporter.public_view import PublicReportProjector
from bundleInspector.reporter.redaction import (
    REDACTED,
    credential_slot_for_name,
    redact_text,
    redact_tree,
    sanitize_report_copy,
)
from bundleInspector.reporter.sarif_reporter import SARIFReporter
from bundleInspector.storage.finding_store import FindingStore
from bundleInspector.storage.models import (
    Category,
    Confidence,
    Evidence,
    Finding,
    Report,
    Severity,
)

CANARY = "BI_CLOSURE_SECRET_CANARY_7f9a2d91"
ORDINARY = "BI_CLOSURE_ORDINARY_7f9a2d91"
_SCANNER_ABSOLUTE_LIMIT_SECONDS = 2.0


def test_js_literal_semantic_redaction_source_cap_is_exact() -> None:
    secret = "AlphaCredential123"
    escaped = "".join(f"\\x{ord(character):02x}" for character in secret)
    opening = 'const z="'
    closing = '";'
    filler = "a" * (
        MAX_JS_LITERAL_SOURCE_CHARACTERS
        - len(opening)
        - len(escaped)
        - len(closing)
    )
    exact = f"{opening}{filler}{escaped}{closing}"
    expected = f"{opening}{filler}{REDACTED}{closing}"

    assert len(exact) == MAX_JS_LITERAL_SOURCE_CHARACTERS
    assert redact_text(exact, ((secret, REDACTED),)) == expected
    assert redact_text(f"{exact} ", ((secret, REDACTED),)) == REDACTED


def test_js_literal_semantic_redaction_provenance_cap_fails_closed() -> None:
    secret = "AlphaCredential123"
    escaped = "".join(f"\\x{ord(character):02x}" for character in secret)
    source = (
        '"'
        + (r"\x61" * (MAX_JS_LITERAL_PROVENANCE_SPANS + 1))
        + escaped
        + '"'
    )

    assert len(source) < MAX_JS_LITERAL_SOURCE_CHARACTERS
    assert redact_text(source, ((secret, REDACTED),)) == REDACTED


def test_js_literal_semantic_redaction_obeys_exact_output_budget() -> None:
    secret = "AlphaCredential123"
    escaped = "".join(f"\\x{ord(character):02x}" for character in secret)
    source = f'"{escaped}"'
    masked = "M" * 20
    expected = f'"{masked}"'

    assert redact_text(
        source,
        ((secret, masked),),
        max_length=len(expected),
    ) == expected
    assert redact_text(
        source,
        ((secret, masked),),
        max_length=len(expected) - 1,
    ) == REDACTED


@pytest.mark.parametrize(
    "source_factory",
    (
        lambda escaped: f'const z="{escaped}',
        lambda escaped: f'const z="{escaped}\nnext',
        lambda escaped: f"const z=`{escaped}",
        lambda escaped: f'const z=`prefix${{"{escaped}"',
        lambda escaped: f'/* "{escaped}"',
        lambda escaped: f"const pattern=/{escaped}",
    ),
    ids=(
        "unterminated-string",
        "string-line-break",
        "unterminated-template",
        "unterminated-interpolation",
        "unterminated-block-comment",
        "unterminated-regex",
    ),
)
def test_js_literal_semantic_redaction_incomplete_lexical_input_fails_closed(
    source_factory: Callable[[str], str],
) -> None:
    secret = "AlphaCredential123"
    escaped = "".join(f"\\x{ord(character):02x}" for character in secret)

    assert redact_text(
        source_factory(escaped),
        ((secret, REDACTED),),
    ) == REDACTED


@pytest.mark.parametrize(
    ("name", "slot"),
    (
        ("aws_secret_access_key", "credential"),
        ("AWS-Secret-Access-Key", "credential"),
        ("secretKey", "credential"),
        ("secretAccessKey", "credential"),
        ("secret_key", "credential"),
        ("privateKey", "credential"),
        ("private_key", "credential"),
        ("clientSecret", "credential"),
        ("client_credential", "credential"),
        ("credentialKey", "credential"),
        ("signatureKey", "signature"),
        ("clientSignature", "signature"),
        ("accessTokenValue", "token"),
        ("tokenValue", "token"),
        ("passwordValue", "credential"),
        ("secretValue", "credential"),
        ("secretHash", "credential"),
        ("clientSecretPlaintext", "credential"),
    ),
)
def test_exact_credential_key_families_are_classified(
    name: str,
    slot: str,
) -> None:
    assert credential_slot_for_name(name, location="query") == slot


@pytest.mark.parametrize(
    "name",
    (
        "publicKey",
        "publishable_key",
        "ssh_public_key",
        "tokenizer",
        "secretary",
        "keyboard",
        "monkey",
        "paginationToken",
        "continuation_token",
        "paginationTokenValue",
        "continuationTokenHash",
        "tokenizerValue",
        "secretaryHash",
        "clientWidth",
        "signatureAlgorithm",
        "signatureAlgorithmValue",
        "publicSecretValue",
    ),
)
def test_public_and_ordinary_key_vocabulary_is_not_credential_data(name: str) -> None:
    assert credential_slot_for_name(name, location="metadata") is None


@pytest.mark.parametrize(
    "source",
    (
        f'config["token"] = "{CANARY}";',
        f"config['aws_secret_access_key'] = build({CANARY});",
        f'config["clientSecret"] = () => "{CANARY}";',
        f'headers.set("Authorization", "{CANARY}");',
        f'requestHeaders.set("X-Api-Key", make("{CANARY}"));',
        f'xhr.setRequestHeader("Authorization", "{CANARY}");',
    ),
)
def test_computed_assignments_and_exact_credential_setters_redact_value_only(
    source: str,
) -> None:
    rendered = redact_text(source)

    assert CANARY not in rendered
    assert REDACTED in rendered


@pytest.mark.parametrize(
    "source",
    (
        f'// config["token"] = "{ORDINARY}";',
        f'/* headers.set("Authorization", "{ORDINARY}"); */',
        f'const prose = "config[\\"token\\"] = \\"{ORDINARY}\\"";',
        f'map.set("token", "{ORDINARY}");',
        f'headers.set(dynamicKey, "{ORDINARY}");',
        'headers.set("Authorization");',
        f'headers.set("Authorization", "{ORDINARY}", extra);',
    ),
)
def test_computed_and_setter_scanner_preserves_non_code_and_wrong_shapes(
    source: str,
) -> None:
    assert redact_text(source) == source


@pytest.mark.parametrize("size_kib", (1, 4, 16, 64))
def test_exact_setter_scanner_plain_identifier_has_absolute_linear_budget(
    size_kib: int,
) -> None:
    source = "a" * (size_kib * 1024)

    started = perf_counter()
    rendered = redact_text(source)
    elapsed = perf_counter() - started

    assert rendered == source
    assert elapsed < _SCANNER_ABSOLUTE_LIMIT_SECONDS, (
        f"{size_kib} KiB identifier took {elapsed:.3f}s"
    )


@pytest.mark.parametrize(
    "tail",
    (
        f'.set("Authorization", "{ORDINARY}");',
        f'Headers.set("ordinary", "{ORDINARY}");',
        '.setRequestHeader("Authorization");',
    ),
    ids=(
        "non-header-set-receiver",
        "header-set-noncredential-key",
        "request-header-wrong-arity",
    ),
)
def test_exact_setter_scanner_failed_64k_shapes_have_absolute_linear_budget(
    tail: str,
) -> None:
    source = ("a" * (65_536 - len(tail))) + tail
    assert len(source) == 65_536

    started = perf_counter()
    rendered = redact_text(source)
    elapsed = perf_counter() - started

    assert rendered == source
    assert elapsed < _SCANNER_ABSOLUTE_LIMIT_SECONDS, (
        f"64 KiB failed setter shape took {elapsed:.3f}s"
    )


@pytest.mark.parametrize(
    "auth",
    (
        {"scheme": "bearer", "in": "header", "header": "Authorization"},
        {"scheme": "basic", "in": "header", "header": "Authorization"},
        {"scheme": "apikey", "in": "header", "header": "X-Api-Key"},
        {"scheme": "cookie", "in": "header", "header": "Cookie"},
    ),
)
def test_request_contract_preserves_only_valid_auth_projection(
    auth: dict[str, str],
) -> None:
    raw = {
        "metadata": {
            "request_contract": {
                "method": "POST",
                "url": "/api/items",
                "auth": auth,
                "body": {
                    "kind": "json",
                    "shape": {"name": "string"},
                    "raw_preview": CANARY,
                },
                "optional": None,
            }
        }
    }

    rendered = redact_tree(raw)
    contract = rendered["metadata"]["request_contract"]

    assert contract["auth"] == auth
    assert "raw_preview" not in contract["body"]
    assert "optional" not in contract
    assert CANARY not in repr(rendered)
    assert redact_tree(rendered) == rendered


@pytest.mark.parametrize(
    "auth",
    (
        {"scheme": CANARY, "in": "header", "header": CANARY},
        {"scheme": "bearer", "in": "query", "header": "Authorization"},
        {"scheme": "apikey", "in": "header", "header": "X-Ordinary"},
        {"scheme": "cookie", "in": "header", "header": "Authorization"},
        {"scheme": "bearer", "in": "header", "header": "Authorization", "raw": CANARY},
    ),
)
def test_request_contract_removes_forged_auth_projection(
    auth: dict[str, str],
) -> None:
    raw = {
        "metadata": {
            "request_contract": {
                "method": "GET",
                "url": "/api/items",
                "auth": auth,
            }
        }
    }

    rendered = redact_tree(raw)
    contract = rendered["metadata"]["request_contract"]

    assert "auth" not in contract
    assert CANARY not in repr(rendered)


@pytest.mark.asyncio
async def test_computed_and_setter_canary_is_absent_from_every_output_channel(
    tmp_path,
) -> None:
    source = (
        f'config["secretAccessKey"] = "{CANARY}"; '
        f'headers.set("Authorization", "{CANARY}"); '
        f'xhr.setRequestHeader("X-Api-Key", "{CANARY}");'
    )
    finding = Finding(
        id="computed-setter-channel-closure",
        rule_id="endpoint-detector",
        category=Category.ENDPOINT,
        severity=Severity.INFO,
        confidence=Confidence.HIGH,
        title=source,
        description=source,
        evidence=Evidence(
            file_url="https://example.test/app.js",
            file_hash="hash",
            line=1,
            snippet=source,
        ),
        extracted_value="/api/items",
        value_type="api_endpoint",
        metadata={
            "source": source,
            "request_contract": {
                "method": "POST",
                "url": "/api/items",
                "headers": {"Authorization": CANARY},
                "query_params": {},
                "body": {"kind": "none", "shape": {}, "raw_preview": source},
                "auth": {
                    "scheme": "bearer",
                    "in": "header",
                    "header": "Authorization",
                },
            },
        },
    )
    report = Report(
        id="computed-setter-channel-report",
        job_id="computed-setter-channel-job",
        findings=[finding],
    )
    report.compute_summary()

    canonical = sanitize_report_copy(report)
    store = FindingStore(tmp_path)
    stored_path = await store.store_report(report)
    restored = await store.get_report(report.id)
    assert restored is not None

    privileged = PrivilegedAnalysisProjector(b"p" * 32)
    contract = privileged.request_contract(
        report,
        finding,
        raw_analysis_key=report.job_id,
    )
    assert contract is not None
    source_slice = redact_source_slice_bytes(
        source.encode(),
        0,
        len(source.encode()),
        (),
        max_length=16_384,
    )
    outputs = (
        canonical.model_dump_json(),
        stored_path.read_text(encoding="utf-8"),
        restored.model_dump_json(),
        DashboardReporter().generate(report),
        SARIFReporter().generate(report),
        PublicReportProjector(b"k" * 32).project(report).model_dump_json(),
        contract.model_dump_json(),
        source_slice,
    )

    assert all(CANARY not in output for output in outputs)
