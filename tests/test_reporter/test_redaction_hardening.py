"""Fail-closed credential redaction and cross-channel fixed-point regressions."""

from __future__ import annotations

import base64
import json
from collections.abc import Iterable
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import Literal, NamedTuple

import pytest
from pydantic import (
    AliasChoices,
    AliasPath,
    BaseModel,
    ConfigDict,
    Field,
    computed_field,
    field_serializer,
    field_validator,
)
from pydantic.dataclasses import dataclass as pydantic_dataclass

import bundleInspector.reporter.redaction as redaction_module
from bundleInspector.core.report_context import provision_dashboard_join_context
from bundleInspector.core.resume_policy import (
    RESUME_SIGNATURE_KEY,
    report_matches_resume_signature,
)
from bundleInspector.mcp_server.privileged.projector import (
    PrivilegedAnalysisProjector,
)
from bundleInspector.mcp_server.privileged.redact import redact_source_slice_bytes
from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.reporter.dashboard_reporter import DashboardReporter
from bundleInspector.reporter.json_reporter import JSONReporter
from bundleInspector.reporter.public_view import (
    PublicReportProjector,
    _SecretReplacementIndex,
)
from bundleInspector.reporter.redaction import (
    REDACTED,
    credential_slot_for_name,
    is_canonical_redaction_mask,
    redact_text,
    redact_tree,
    redact_url_query_values,
    sanitize_checkpoint_copy,
    sanitize_finding_copy,
    sanitize_report_copy,
    sanitize_uri,
)
from bundleInspector.reporter.sarif_reporter import SARIFReporter
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.detectors.endpoints import EndpointDetector
from bundleInspector.storage.finding_store import FindingStore
from bundleInspector.storage.models import (
    AnalysisCompleteness,
    AssetProvenance,
    Category,
    CompletenessIssue,
    CompletenessStatus,
    Confidence,
    Evidence,
    Finding,
    JSAsset,
    JSReference,
    JSReferenceBodyRef,
    LoadMethod,
    PipelineCheckpoint,
    Report,
    Severity,
    SourceRedactionAuthority,
    SourceRedactionAuthorityV2,
    SourceRedactionRecipe,
    SourceRedactionRecipeSegment,
    SourceSecretWitness,
)

CANARY = "BI_REDACTION_RAW_CANARY_7f9a2d91"
ORDINARY = "BI_ORDINARY_VALUE_7f9a2d91"
VALIDATOR_CANARY = "RAW_VALIDATOR_SECRET_7f9a2d91"
SERIALIZER_CANARY = "RAW_SERIALIZER_SECRET_7f9a2d91"
COMPUTED_CANARY = "RAW_COMPUTED_SECRET_7f9a2d91"
EXCLUDED_CANARY = "RAW_EXCLUDED_SECRET_7f9a2d91"
CONDITIONAL_EXCLUDED_CANARY = "RAW_CONDITIONAL_EXCLUDE_SECRET_7f9a2d91"


def _always_exclude(_value: object) -> bool:
    return True


class _NestedRedactionProjection(BaseModel):
    kind: Literal["critical"] = "critical"
    message: str
    password: str
    token: str


class _RecursiveRedactionProjection(BaseModel):
    message: str
    child: _RecursiveRedactionProjection | None = None


class _NumericSensitiveProjection(BaseModel):
    password: int
    token: float


class _HookedSensitiveProjection(BaseModel):
    password: str
    ordinary: str

    @field_validator("password", mode="before")
    @classmethod
    def restore_raw_password(cls, _value: object) -> str:
        return VALIDATOR_CANARY

    @field_serializer("ordinary")
    def serialize_ordinary_as_secret(self, _value: str) -> str:
        return SERIALIZER_CANARY

    @computed_field
    @property
    def raw_computed(self) -> str:
        return COMPUTED_CANARY


class _AliasedSensitiveProjection(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    alias_value: str = Field(alias="password")
    choice_value: str = Field(
        validation_alias=AliasChoices(
            "ordinary_choice",
            AliasPath("credentials", "token"),
        )
    )
    serialized_value: str = Field(serialization_alias="client_secret")
    ordinary: str = Field(alias="displayName")


class _ExcludedSensitiveProjection(BaseModel):
    password: str = Field(default=EXCLUDED_CANARY, exclude=True)
    ordinary: str


class _ConditionalExcludedProjection(BaseModel):
    conditional: str = Field(
        default=CONDITIONAL_EXCLUDED_CANARY,
        exclude_if=_always_exclude,
    )
    ordinary: str


@dataclass(frozen=True, slots=True)
class _StdlibSensitiveProjection:
    password: str
    message: str


@dataclass
class _RecursiveDataclassProjection:
    password: str
    message: str
    child: object | None = None


@pydantic_dataclass
class _PydanticSensitiveProjection:
    token: str
    message: str


@pydantic_dataclass
class _HookedPydanticDataclass:
    password: str
    ordinary: str
    excluded: str = Field(default=EXCLUDED_CANARY, exclude=True)

    @field_serializer("ordinary")
    def serialize_ordinary_as_secret(self, _value: str) -> str:
        return SERIALIZER_CANARY

    @computed_field
    @property
    def raw_computed(self) -> str:
        return COMPUTED_CANARY


class _SensitiveNamedTuple(NamedTuple):
    password: str
    message: str


@dataclass(frozen=True)
class _ThreeFieldProjection:
    first: str
    second: str
    third: str


@dataclass(frozen=True)
class _FourFieldProjection:
    first: str
    second: str
    third: str
    fourth: str


def test_redact_tree_bounds_repeated_scalar_and_key_work(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """One request must redact each repeated schema scalar only a bounded number of times."""
    text_calls = 0
    slot_calls = 0
    original_redact_text = redaction_module.redact_text
    original_credential_slot = redaction_module.credential_slot_for_name

    def counted_redact_text(
        value: str,
        replacements: Iterable[tuple[str, str]] = (),
        *,
        public: bool = False,
        max_length: int | None = None,
    ) -> str:
        nonlocal text_calls
        text_calls += 1
        return original_redact_text(
            value,
            replacements,
            public=public,
            max_length=max_length,
        )

    def counted_credential_slot(
        name: str,
        *,
        location: str,
    ) -> redaction_module.CredentialSlot | None:
        nonlocal slot_calls
        slot_calls += 1
        return original_credential_slot(name, location=location)

    monkeypatch.setattr(redaction_module, "redact_text", counted_redact_text)
    monkeypatch.setattr(
        redaction_module,
        "credential_slot_for_name",
        counted_credential_slot,
    )
    payload = {
        "findings": [
            {
                "title": "Ordinary endpoint",
                "category": "endpoint",
                "metadata": {"method": "GET"},
            }
            for _ in range(2_000)
        ]
    }

    rendered = redact_tree(payload)

    assert rendered == payload
    assert text_calls <= 32
    assert slot_calls <= 64


def test_redact_tree_request_cache_does_not_cross_replacement_or_public_boundaries() -> None:
    secret = "RAW_REQUEST_LOCAL_CACHE_CANARY_7f9a2d91"
    uri = "https://target.example/private/path?view=summary"

    first = redact_tree(
        {"value": secret, "uri": uri},
        ((secret, "FIRST_MASK"),),
    )
    second = redact_tree(
        {"value": secret, "uri": uri},
        ((secret, "SECOND_MASK"),),
    )
    public = redact_tree(
        {"value": secret, "uri": uri},
        ((secret, "SECOND_MASK"),),
        public=True,
    )

    assert first == {"value": "FIRST_MASK", "uri": uri}
    assert second == {"value": "SECOND_MASK", "uri": uri}
    assert public == {
        "value": "SECOND_MASK",
        "uri": "https://target.example/[resource]",
    }


def test_request_redaction_memo_enforces_entry_and_character_bounds() -> None:
    entry_limited = redaction_module._RequestRedactionMemo((), public=False)
    for index in range(redaction_module._REQUEST_MEMO_MAX_ENTRIES + 100):
        entry_limited.redact_text(f"ordinary-{index}")

    assert (
        len(entry_limited.text_cache) + len(entry_limited.sensitive_key_cache)
        == redaction_module._REQUEST_MEMO_MAX_ENTRIES
    )
    assert entry_limited.stored_chars <= redaction_module._REQUEST_MEMO_MAX_CHARS

    character_limited = redaction_module._RequestRedactionMemo((), public=False)
    for index in range(80):
        character_limited.redact_text(f"ordinary-{index}-" + ("x" * 20_000))

    assert character_limited.stored_chars <= redaction_module._REQUEST_MEMO_MAX_CHARS
    assert len(character_limited.text_cache) < 80


def test_model_aware_urls_keep_identity_while_removing_credentials() -> None:
    secret = "a"
    raw_url = "https://user:a@example.test/a.js?token=a&view=a#fragment"
    finding = Finding(
        id="a-finding",
        rule_id="secret.authority",
        category=Category.SECRET,
        severity=Severity.CRITICAL,
        confidence=Confidence.HIGH,
        title="FREE::a::TEXT",
        evidence=Evidence(
            file_url=raw_url,
            file_hash="f" * 64,
            line=1,
        ),
        extracted_value=secret,
        masked_value="[MASKED]",
    )
    report = Report(
        id="a-report",
        job_id="a-job",
        seed_urls=[raw_url],
        findings=[finding],
    )

    internal = sanitize_report_copy(report)
    public = sanitize_report_copy(report, public=True)

    for selected in (internal.seed_urls[0], internal.findings[0].evidence.file_url):
        assert selected.startswith("https://example.test/a.js?")
        assert "user:" not in selected
        assert "token=a" not in selected
        assert f"token={REDACTED}" in selected
        assert "view=a" in selected
        assert "#fragment" not in selected
    for selected in (public.seed_urls[0], public.findings[0].evidence.file_url):
        assert selected == "https://example.test/[resource]"


@pytest.mark.asyncio
async def test_model_aware_urls_remove_long_known_secret_at_rest(tmp_path) -> None:
    secret = "highentropysecret0123456789"
    raw_url = (
        f"https://{secret}.example.test/static/{secret}/app.js"
        f"?view={secret}&page=2"
    )
    finding = Finding(
        id="long-url-secret-finding",
        rule_id="secret.authority",
        category=Category.SECRET,
        severity=Severity.CRITICAL,
        confidence=Confidence.HIGH,
        title=f"FREE::{secret}::TEXT",
        evidence=Evidence(file_url=raw_url, file_hash="f" * 64, line=1),
        extracted_value=secret,
        masked_value="[MASKED]",
    )
    report = Report(
        id="long-url-secret-report",
        job_id="long-url-secret-job",
        seed_urls=[raw_url],
        findings=[finding],
    )

    sanitized = sanitize_report_copy(report)

    assert secret not in sanitized.seed_urls[0]
    assert secret not in sanitized.findings[0].evidence.file_url
    store = FindingStore(tmp_path)
    report_path = await store.store_report(report)
    first_payload = report_path.read_bytes()
    assert secret.encode() not in first_payload
    restored = await FindingStore(tmp_path).get_report(report.id)
    assert restored is not None
    assert secret not in restored.seed_urls[0]
    assert secret not in restored.findings[0].evidence.file_url
    await FindingStore(tmp_path).store_report(restored)
    assert report_path.read_bytes() == first_payload


def test_model_aware_urls_cover_every_declared_uri_field_and_encoded_secret() -> None:
    secret = "all-structural-uri-secret-0123456789"

    def uri(label: str) -> str:
        return f"https://example.test/{label}/{secret}.js?view={secret}"

    provenance = AssetProvenance(url=uri("provenance"))
    asset = JSAsset(
        id="uri-asset",
        url=uri("asset"),
        content_hash="f" * 64,
        sourcemap_url=uri("sourcemap"),
        provenance=[provenance],
        language_hint="javascript",
    )
    finding = Finding(
        id="uri-finding",
        rule_id="secret.authority",
        category=Category.SECRET,
        severity=Severity.CRITICAL,
        confidence=Confidence.HIGH,
        title=f"title::{secret}",
        evidence=Evidence(
            file_url=uri("evidence"),
            original_file_url=uri("original"),
            file_hash=asset.content_hash,
            line=1,
        ),
        extracted_value=secret,
        masked_value="[MASKED]",
        metadata={secret: "metadata must not create a structural exemption"},
    )
    report = Report(
        seed_urls=[uri("seed")],
        assets=[asset],
        findings=[finding],
    )
    reference = JSReference(
        url=uri("reference"),
        provenance=[AssetProvenance(url=uri("reference-provenance"))],
    )
    checkpoint = PipelineCheckpoint(
        job_id="uri-job",
        seed_urls=[uri("checkpoint-seed")],
        js_refs=[reference],
        findings=[finding],
    )

    sanitized_report = sanitize_report_copy(report)
    sanitized_checkpoint = sanitize_checkpoint_copy(checkpoint)

    assert secret not in sanitized_report.model_dump_json()
    assert secret not in sanitized_checkpoint.model_dump_json()
    assert sanitized_report.assets[0].url != asset.url
    assert sanitized_report.assets[0].sourcemap_url != asset.sourcemap_url
    assert sanitized_report.assets[0].provenance[0].url != provenance.url
    assert (
        sanitized_checkpoint.js_refs[0].url
        != checkpoint.js_refs[0].url
    )

    encoded = "".join(f"%{byte:02X}" for byte in secret.encode("utf-8"))
    encoded_url = f"https://example.test/static/{encoded}/app.js"
    encoded_finding = finding.model_copy(
        update={
            "id": "encoded-uri-finding",
            "evidence": finding.evidence.model_copy(
                update={
                    "file_url": encoded_url,
                    "original_file_url": encoded_url,
                }
            ),
        },
        deep=True,
    )
    encoded_report = Report(
        seed_urls=[encoded_url],
        findings=[encoded_finding],
    )
    encoded_sanitized = sanitize_report_copy(encoded_report)

    assert encoded_sanitized.seed_urls == [REDACTED]
    assert encoded_sanitized.findings[0].evidence.file_url == REDACTED
    assert encoded_sanitized.findings[0].evidence.original_file_url == REDACTED


@pytest.mark.parametrize(
    "secret",
    (
        "a",
        "category",
        "critical",
        "javascript",
        "structural-id-secret",
        "f" * 64,
    ),
)
def test_model_aware_url_exemption_is_exact_declared_structure(secret: str) -> None:
    raw_url = f"https://example.test/static/{secret}.js?view={secret}"
    finding_id = (
        secret if secret == "structural-id-secret" else "url-structure-finding"
    )
    file_hash = secret if secret == "f" * 64 else "e" * 64
    finding = Finding(
        id=finding_id,
        rule_id="secret.authority",
        category=Category.SECRET,
        severity=Severity.CRITICAL,
        confidence=Confidence.HIGH,
        title=f"title::{secret}",
        evidence=Evidence(file_url=raw_url, file_hash=file_hash, line=1),
        extracted_value=secret,
        masked_value="[MASKED]",
    )
    report = Report(
        seed_urls=[raw_url],
        assets=[
            JSAsset(
                id="literal-asset",
                url="https://example.test/literal.js",
                content_hash="d" * 64,
                language_hint="javascript",
            )
        ],
        findings=[finding],
    )

    sanitized = sanitize_report_copy(report)

    assert sanitized.seed_urls == [raw_url]
    assert sanitized.findings[0].evidence.file_url == raw_url
    assert sanitized.findings[0].id == finding_id
    assert sanitized.findings[0].evidence.file_hash == file_hash
    assert sanitized.assets[0].language_hint == "javascript"


def test_model_aware_url_nonexempt_overlap_wins_over_structural_exemption() -> None:
    raw_url = "https://example.test/static/critical.js?view=critical"

    def finding(identifier: str, secret: str) -> Finding:
        return Finding(
            id=identifier,
            rule_id="secret.authority",
            category=Category.SECRET,
            severity=Severity.CRITICAL,
            confidence=Confidence.HIGH,
            title=f"title::{secret}",
            evidence=Evidence(
                file_url="https://example.test/source.js",
                file_hash="f" * 64,
                line=1,
            ),
            extracted_value=secret,
            masked_value="[MASKED]",
        )

    report = Report(
        seed_urls=[raw_url],
        findings=[
            finding("lowercase-structural-secret", "critical"),
            finding("uppercase-nonstructural-secret", "CRITICAL"),
        ],
    )

    sanitized = sanitize_report_copy(report)

    assert "critical" not in sanitized.seed_urls[0].casefold()
    assert sanitized.findings[0].severity == Severity.CRITICAL
    assert sanitized.findings[1].severity == Severity.CRITICAL


@pytest.mark.parametrize(
    ("secret", "raw_url"),
    (
        (
            "päss",
            "https://xn%2D%2Dxpssy%2Dhra.example.test/static.js",
        ),
        ("päss", "//xn--xpssy-hra.example.test/static.js"),
        ("secret", "https://SEC%00RET.example.test/static.js"),
        ("secret", "https://sec%2500ret.example.test/static.js"),
        ("secret", "https://SE%2543RET.example.test/static.js"),
        (
            "Secret Alpha",
            "https://example.test/static.js?view=Secret+Alpha",
        ),
        (
            "Secret Alpha",
            "https://example.test/static/Secret%252520Alpha.js",
        ),
        ("ffi-secret", "https://example.test/static/ﬃ-secret.js"),
        ("ABC-secret", "https://example.test/static/ＡＢＣ-secret.js"),
        ("1-secret", "https://example.test/static/①-secret.js"),
    ),
)
def test_model_aware_uri_canonicalization_closure(
    secret: str,
    raw_url: str,
) -> None:
    finding = Finding(
        id="uri-canonicalization-finding",
        rule_id="secret.uri-canonicalization",
        category=Category.SECRET,
        severity=Severity.CRITICAL,
        confidence=Confidence.HIGH,
        title=f"title::{secret}",
        evidence=Evidence(file_url=raw_url, file_hash="f" * 64, line=1),
        extracted_value=secret,
        masked_value="[MASKED]",
    )
    report = Report(seed_urls=[raw_url], findings=[finding])

    internal = sanitize_report_copy(report)
    public = sanitize_report_copy(report, public=True)

    assert internal.seed_urls == [REDACTED]
    assert internal.findings[0].evidence.file_url == REDACTED
    assert public.seed_urls == [REDACTED]
    assert public.findings[0].evidence.file_url == REDACTED


def test_model_aware_uri_token_cap_and_public_local_schemes_fail_closed() -> None:
    secret = "päss"
    oversized = (
        "custom://"
        + ("u" * 16_384)
        + "@xn--xpssy-hra.example.test/static.js"
    )
    finding = Finding(
        id="uri-cap-finding",
        rule_id="secret.uri-cap",
        category=Category.SECRET,
        severity=Severity.CRITICAL,
        confidence=Confidence.HIGH,
        title=f"title::{secret}",
        evidence=Evidence(file_url=oversized, file_hash="f" * 64, line=1),
        extracted_value=secret,
        masked_value="[MASKED]",
    )
    capped = sanitize_report_copy(
        Report(seed_urls=[oversized], findings=[finding])
    )

    assert capped.seed_urls == [REDACTED]
    assert capped.findings[0].evidence.file_url == REDACTED

    for local_uri in (
        "//user:pass@example.test/private?q=ordinary#fragment",
        "file:///C:/private/path#fragment",
        "webpack:///src/private.ts#fragment",
    ):
        public = sanitize_report_copy(
            Report(seed_urls=[local_uri]),
            public=True,
        )
        assert public.seed_urls == ["[local-resource]"]


def test_structural_uri_composition_boundaries_and_fixed_points() -> None:
    def report_for(secret: str, raw_url: str, *, structural: bool = False) -> Report:
        return Report(
            seed_urls=[raw_url],
            findings=[
                Finding(
                    id=secret if structural else f"uri-boundary-{len(raw_url)}",
                    rule_id="secret.uri-boundary",
                    category=Category.SECRET,
                    severity=Severity.CRITICAL,
                    confidence=Confidence.HIGH,
                    title=f"title::{secret}",
                    evidence=Evidence(
                        file_url=raw_url,
                        file_hash="f" * 64,
                        line=1,
                    ),
                    extracted_value=secret,
                    masked_value="[MASKED]",
                )
            ],
        )

    path_plus = "https://example.test/static/A+B.js"
    query_plus = "https://example.test/static/app.js?view=A+B"
    assert sanitize_report_copy(
        report_for("A B", path_plus)
    ).seed_urls == [path_plus]
    assert sanitize_report_copy(
        report_for("A B", query_plus)
    ).seed_urls == [REDACTED]

    exact_and_inverse = (
        "https://example.test/static/ffi-secret/ﬃ-secret.js"
    )
    percent_then_nfkc = (
        "https://example.test/static/%EF%AC%83-secret.js"
    )
    assert sanitize_report_copy(
        report_for("ffi-secret", exact_and_inverse, structural=True)
    ).seed_urls == [REDACTED]
    assert sanitize_report_copy(
        report_for("ffi-secret", percent_then_nfkc)
    ).seed_urls == [REDACTED]

    malformed = "https://example.test/static/%ZZ-ordinary.js"
    assert sanitize_report_copy(
        report_for("unrelated-secret-0123456789", malformed)
    ).seed_urls == [malformed]

    prefix = "custom://example.test/"
    exact_limit = prefix + ("x" * (16_384 - len(prefix)))
    over_limit = exact_limit + "x"
    bounded = sanitize_report_copy(
        Report(seed_urls=[exact_limit, over_limit, REDACTED])
    )
    assert bounded.seed_urls == [exact_limit, REDACTED, REDACTED]


def test_model_aware_uri_exact_exemption_does_not_cover_semantic_variants() -> None:
    secret = "StructSecretABC"
    variant_url = "https://example.test/static/structsecretabc.js"
    finding = Finding(
        id=secret,
        rule_id="secret.uri-exact-exemption",
        category=Category.SECRET,
        severity=Severity.CRITICAL,
        confidence=Confidence.HIGH,
        title=f"title::{secret}",
        evidence=Evidence(
            file_url=variant_url,
            file_hash="f" * 64,
            line=1,
        ),
        extracted_value=secret,
        masked_value="[MASKED]",
    )

    sanitized = sanitize_report_copy(
        Report(seed_urls=[variant_url], findings=[finding])
    )

    assert sanitized.findings[0].id == secret
    assert "structsecretabc" not in sanitized.seed_urls[0].casefold()
    assert (
        "structsecretabc"
        not in sanitized.findings[0].evidence.file_url.casefold()
    )


def test_uri_semantic_fields_preserve_short_exact_structure_only() -> None:
    short_secret = "a"
    parent_url = "https://example.test/a-parent.js"
    route = "/a"
    finding = Finding(
        id="uri-semantic-fields-finding",
        rule_id="secret.uri-semantics",
        category=Category.SECRET,
        severity=Severity.CRITICAL,
        confidence=Confidence.HIGH,
        title="title::a",
        evidence=Evidence(
            file_url="https://example.test/a.js",
            file_hash="f" * 64,
            line=1,
        ),
        extracted_value=short_secret,
        masked_value="[MASKED]",
    )
    asset = JSAsset(
        id="uri-semantic-asset",
        url="https://example.test/a.js",
        content_hash="f" * 64,
        initiator=parent_url,
        load_context=route,
        provenance=[
            AssetProvenance(
                url="https://example.test/a.js",
                initiator=parent_url,
                load_context=route,
            )
        ],
    )
    reference = JSReference(
        url="https://example.test/a.js",
        initiator=parent_url,
        load_context=route,
        provenance=[
            AssetProvenance(
                url="https://example.test/a.js",
                initiator=parent_url,
                load_context=route,
            )
        ],
    )

    report = sanitize_report_copy(Report(assets=[asset], findings=[finding]))
    checkpoint = sanitize_checkpoint_copy(
        PipelineCheckpoint(
            job_id="uri-semantic-job",
            js_refs=[reference],
            findings=[finding],
        )
    )

    assert report.assets[0].initiator == parent_url
    assert report.assets[0].load_context == route
    assert report.assets[0].provenance[0].initiator == parent_url
    assert report.assets[0].provenance[0].load_context == route
    assert checkpoint.js_refs[0].initiator == parent_url
    assert checkpoint.js_refs[0].load_context == route
    assert checkpoint.js_refs[0].provenance[0].initiator == parent_url
    assert checkpoint.js_refs[0].provenance[0].load_context == route


def test_checkpoint_body_descriptor_survives_secret_subject_hash_collision() -> None:
    descriptor_hash = "a" * 64
    body_ref = JSReferenceBodyRef(
        kind="captured_bytes",
        sha256=descriptor_hash,
        plaintext_size=32,
    )
    finding = Finding(
        id="body-descriptor-secret-collision",
        rule_id="secret.body-descriptor-collision",
        category=Category.SECRET,
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        title="Secret",
        evidence=Evidence(
            file_url="https://example.test/private.js",
            file_hash="f" * 64,
            line=1,
        ),
        extracted_value=descriptor_hash,
    )
    checkpoint = PipelineCheckpoint(
        schema_version=2,
        job_id="body-descriptor-redaction",
        stage="crawl",
        js_refs=[
            JSReference(
                url="https://example.test/private.js",
                method=LoadMethod.NETWORK_CAPTURE,
                body_ref=body_ref,
            )
        ],
        findings=[finding],
    )

    sanitized = sanitize_checkpoint_copy(checkpoint)

    assert sanitized.js_refs[0].body_ref == body_ref
    assert sanitized.findings[0].extracted_value != descriptor_hash
    assert sanitize_checkpoint_copy(sanitized) == sanitized


def test_model_aware_raw_asset_opt_in_redacts_without_dropping_content() -> None:
    source = b'const password = "a";'
    asset = JSAsset(
        id="a-asset",
        url="https://example.test/a.js",
        content_hash="f" * 64,
        normalized_hash="f" * 64,
        content=source,
        sourcemap_content=source,
        size=len(source),
        language_hint="javascript",
    )
    finding = Finding(
        id="a-finding",
        rule_id="secret.authority",
        category=Category.SECRET,
        severity=Severity.CRITICAL,
        confidence=Confidence.HIGH,
        title="FREE::a::TEXT",
        evidence=Evidence(
            file_url=asset.url,
            file_hash=asset.content_hash,
            line=1,
        ),
        extracted_value="a",
        masked_value="[MASKED]",
    )
    report = Report(assets=[asset], findings=[finding])

    raw_projection = sanitize_report_copy(report, include_raw_assets=True)
    default_projection = sanitize_report_copy(report)

    assert raw_projection.assets[0].content
    assert raw_projection.assets[0].sourcemap_content
    assert source not in {
        raw_projection.assets[0].content,
        raw_projection.assets[0].sourcemap_content,
    }
    assert b'"a"' not in raw_projection.assets[0].content
    assert b'"a"' not in raw_projection.assets[0].sourcemap_content
    assert raw_projection.assets[0].id == asset.id
    assert raw_projection.assets[0].content_hash == asset.content_hash
    assert raw_projection.assets[0].language_hint == asset.language_hint
    assert default_projection.assets[0].content == b""
    assert default_projection.assets[0].sourcemap_content is None


def test_invalid_utf8_raw_asset_fails_closed_and_raw_off_skips_byte_traversal(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    credential = b"\xffpassword=RAW_INVALID_UTF8_PASSWORD_7f9a2d91"
    asset = JSAsset(
        id="invalid-utf8-asset",
        url="https://example.test/invalid.js",
        content_hash="f" * 64,
        content=credential,
        sourcemap_content=credential,
        size=len(credential),
        language_hint="javascript",
    )
    report = Report(assets=[asset])
    rendered = json.loads(
        JSONReporter(include_raw=True, mask_secrets=True).generate(report)
    )
    raw_content = base64.b64decode(
        rendered["assets"][0]["content"],
        validate=True,
    )
    raw_sourcemap = base64.b64decode(
        rendered["assets"][0]["sourcemap_content"],
        validate=True,
    )

    assert credential not in {raw_content, raw_sourcemap}
    assert b"RAW_INVALID_UTF8_PASSWORD_7f9a2d91" not in raw_content
    assert b"RAW_INVALID_UTF8_PASSWORD_7f9a2d91" not in raw_sourcemap

    original_redact_tree = redaction_module.redact_tree

    def reject_discarded_bytes(value, *args, **kwargs):
        if value is credential:
            raise AssertionError("raw-off sanitizer traversed discarded bytes")
        return original_redact_tree(value, *args, **kwargs)

    monkeypatch.setattr(redaction_module, "redact_tree", reject_discarded_bytes)
    default_projection = sanitize_report_copy(report, include_raw_assets=False)

    assert default_projection.assets[0].content == b""
    assert default_projection.assets[0].sourcemap_content is None


def test_model_aware_summary_and_nested_any_preserve_only_declared_structure() -> None:
    secret = "critical"
    injected_key = f"custom-{secret}"
    nested_model = _NestedRedactionProjection(
        message=f"NESTED::{secret}::TEXT",
        password=ORDINARY,
        token=ORDINARY,
    )
    direct = redact_tree(nested_model)
    finding = Finding(
        id="summary-structure-finding",
        rule_id="secret.authority",
        category=Category.SECRET,
        severity=Severity.CRITICAL,
        confidence=Confidence.HIGH,
        title=f"FREE::{secret}::TEXT",
        evidence=Evidence(file_url="fixture.js", file_hash="f" * 64, line=1),
        extracted_value=secret,
        masked_value="[MASKED]",
        metadata={
            injected_key: f"FREE::{secret}::TEXT",
            "nested_model": nested_model,
        },
    )
    report = Report(findings=[finding])
    report.summary.findings_by_severity = {"critical": 1, injected_key: 2}

    sanitized = sanitize_report_copy(report)
    summary = sanitized.summary.findings_by_severity
    metadata = sanitized.findings[0].metadata
    nested = metadata["nested_model"]

    assert summary["critical"] == 1
    assert injected_key not in summary
    assert len(summary) == 2
    assert injected_key not in metadata
    assert nested["kind"] != "critical"
    assert "critical" not in nested["kind"]
    assert secret not in nested["message"]
    assert direct["password"] == REDACTED
    assert direct["token"] == REDACTED
    assert nested["password"] == REDACTED
    assert nested["token"] == REDACTED
    assert f"::{secret}::" not in repr(metadata)


def test_sensitive_mapping_and_model_values_fail_closed_without_partial_leaks() -> None:
    payload = {
        "password": 1234,
        "token": 12.5,
        "api_key": "plainsecret\x00",
        "client_secret": "https://example.test/plainsecret#fragment",
        "masked_token": "[MASKED]",
    }
    sensitive_controls = redact_tree(
        {
            "password": True,
            "authorization": False,
            "token": None,
        }
    )
    ordinary_controls = {
        "password_enabled": True,
        "token_optional": None,
        "paginationToken": "page-2",
        "tokenizer": "tree-sitter",
        "token_count": 17,
    }

    rendered = redact_tree(payload)
    nested = redact_tree(_NumericSensitiveProjection(password=1234, token=12.5))

    assert rendered == {
        "password": REDACTED,
        "token": REDACTED,
        "api_key": REDACTED,
        "client_secret": REDACTED,
        "masked_token": "[MASKED]",
    }
    assert sensitive_controls == {
        "password": True,
        "authorization": False,
        "token": None,
    }
    assert redact_tree(ordinary_controls) == ordinary_controls
    assert nested == {"password": REDACTED, "token": REDACTED}
    assert "plainsecret" not in repr(rendered)


def test_sensitive_special_cases_accept_only_closed_canonical_values() -> None:
    endpoint_markers = (
        "<REDACTED_BEARER>",
        "<REDACTED_BASIC>",
        "<REDACTED_APIKEY>",
        "<REDACTED_COOKIE>",
        "<REDACTED_SIGNATURE>",
        "<REDACTED_CREDENTIAL>",
        "<REDACTED_TOKEN>",
    )
    for marker in endpoint_markers:
        assert redact_tree({"token": marker}) == {"token": marker}

    for candidate in (
        "<REDACTED_SUPERSECRET>",
        "<REDACTED_token>",
        "prefix<REDACTED_TOKEN>",
        "<REDACTED_TOKEN>suffix",
        "<REDACTED_TOKEN>\x00",
    ):
        assert redact_tree({"token": candidate}) == {"token": REDACTED}

    masked_fields = redact_tree(
        {
            "masked_fields": {
                "token": "rawplain",
                "api_key": "plainsecret\x00",
                "client_secret": (
                    "https://example.test/plainsecret#fragment"
                ),
                "private_key": "plainsecret\ud800tail",
                "password": 1234,
                "ordinary": "RAW_ORDINARY_MASKED_FIELD_7f9a2d91",
                "canonical": "[MASKED]",
                "visible_shape": "ABCD********WXYZ",
            }
        }
    )
    assert masked_fields == {
        "masked_fields": {
            "token": REDACTED,
            "api_key": REDACTED,
            "client_secret": REDACTED,
            "private_key": REDACTED,
            "password": REDACTED,
            "ordinary": REDACTED,
            "canonical": "[MASKED]",
            "visible_shape": REDACTED,
        }
    }
    assert "plainsecret" not in repr(masked_fields)
    assert "RAW_ORDINARY" not in repr(masked_fields)


def test_sensitive_key_canonicalization_closes_plural_auth_and_unicode_families() -> None:
    raw = "RAW_CANONICAL_KEY_SECRET_7f9a2d91"
    sensitive_names = (
        "authentication",
        "auth_header",
        "auth_key",
        "x-auth",
        "credentials",
        "passwords",
        "secrets",
        "tokens",
        "api_keys",
        "cookies",
        "sessions",
        "private_keys",
        "client_secrets",
        "signatures",
        "accessTokens",
        "secretValues",
        "ｐａｓｓｗｏｒｄ",
        "ａｐｉ＿ｋｅｙ",
        "pass%2577ord",
        "%2570%2561%2573%2573%2577%256f%2572%2564",
        "api%255fkey",
    )
    ordinary_names = (
        "paginationToken",
        "tokenizer",
        "token_count",
        "colorToken",
        "design_token",
        "syntaxToken",
        "parserToken",
        "cancellationToken",
        "cookiePolicy",
        "signatureAlgorithm",
        "secretary",
        "authorship",
    )

    rendered_sensitive = redact_tree(
        {name: f"{raw}-{index}" for index, name in enumerate(sensitive_names)}
    )
    ordinary = {
        name: f"ordinary-{index}" for index, name in enumerate(ordinary_names)
    }

    assert set(rendered_sensitive) == set(sensitive_names)
    assert all(value == REDACTED for value in rendered_sensitive.values())
    assert redact_tree(ordinary) == ordinary

    exact_name_limit = "x" * 4_096
    over_name_limit = exact_name_limit + "x"
    assert redact_tree(
        {
            exact_name_limit: "ordinary",
            over_name_limit: raw,
        }
    ) == {
        exact_name_limit: "ordinary",
        over_name_limit: REDACTED,
    }


@pytest.mark.asyncio
async def test_mask_shaped_raw_secret_is_not_treated_as_sanitizer_provenance(
    tmp_path,
) -> None:
    secret = "ABCD********WXYZ"
    finding = Finding(
        id="mask-shaped-raw-finding",
        rule_id="secret.mask-shaped",
        category=Category.SECRET,
        severity=Severity.CRITICAL,
        confidence=Confidence.HIGH,
        title=f"title::{secret}",
        evidence=Evidence(
            file_url="fixture.js",
            file_hash="f" * 64,
            line=1,
            snippet=f'password="{secret}"',
        ),
        extracted_value=secret,
        masked_value=None,
        metadata={"password": secret},
    )
    report = Report(
        id="mask-shaped-raw-report",
        job_id="mask-shaped-raw-job",
        findings=[finding],
    )

    sanitized = sanitize_report_copy(report)
    rendered = sanitized.model_dump_json()

    assert sanitized.findings[0].extracted_value == REDACTED
    assert sanitized.findings[0].masked_value == REDACTED
    assert sanitized.findings[0].metadata["password"] == REDACTED
    assert secret not in rendered
    assert redact_tree({"password": secret}) == {"password": REDACTED}

    path = await FindingStore(tmp_path).store_report(report)
    first_payload = path.read_bytes()
    assert secret.encode() not in first_payload
    restored = await FindingStore(tmp_path).get_report(report.id)
    assert restored is not None
    await FindingStore(tmp_path).store_report(restored)
    assert path.read_bytes() == first_payload


def test_request_auth_projection_redacts_known_field_secret_and_rejects_casing() -> None:
    secret = "RAW_AUTH_FIELD_SECRET_7f9a2d91"
    payload = {
        "request_contract": {
            "auth": {
                "scheme": "token",
                "in": "query",
                "header": f"{secret}_token",
            }
        }
    }

    rendered = redact_tree(payload, ((secret, "[AUTH-SECRET]"),))
    assert rendered == {
        "request_contract": {
            "auth": {
                "scheme": "token",
                "in": "query",
                "header": "[AUTH-SECRET]_token",
            }
        }
    }
    assert secret not in repr(rendered)

    forged_casing = {
        "request_contract": {
            "auth": {
                "scheme": "TOKEN",
                "in": "QUERY",
                "header": "sessionToken",
            }
        }
    }
    assert redact_tree(forged_casing) == {"request_contract": {}}


@pytest.mark.asyncio
async def test_dataclass_any_boundary_redacts_credentials_and_persistence(
    tmp_path,
) -> None:
    known_secret = "known-dataclass-secret-0123456789"
    raw_password = "RAW_STDLIB_PASSWORD_7f9a2d91"
    raw_token = "RAW_PYDANTIC_TOKEN_7f9a2d91"
    stdlib_value = _StdlibSensitiveProjection(
        password=raw_password,
        message=f"stdlib::{known_secret}::message",
    )
    pydantic_value = _PydanticSensitiveProjection(
        token=raw_token,
        message=f"pydantic::{known_secret}::message",
    )
    cyclic_value = _RecursiveDataclassProjection(
        password=raw_password,
        message="cyclic-neighbor",
    )
    cyclic_value.child = cyclic_value

    direct_stdlib = redact_tree(
        stdlib_value,
        ((known_secret, "[KNOWN-SECRET]"),),
    )
    direct_pydantic = redact_tree(
        pydantic_value,
        ((known_secret, "[KNOWN-SECRET]"),),
    )
    direct_cycle = redact_tree(cyclic_value)

    assert direct_stdlib == {
        "password": REDACTED,
        "message": "stdlib::[KNOWN-SECRET]::message",
    }
    assert direct_pydantic == {
        "token": REDACTED,
        "message": "pydantic::[KNOWN-SECRET]::message",
    }
    assert direct_cycle == {
        "password": REDACTED,
        "message": "cyclic-neighbor",
        "child": REDACTED,
    }

    finding = Finding(
        id="dataclass-any-finding",
        rule_id="secret.authority",
        category=Category.SECRET,
        severity=Severity.CRITICAL,
        confidence=Confidence.HIGH,
        title=f"finding::{known_secret}::title",
        evidence=Evidence(file_url="fixture.js", file_hash="f" * 64, line=1),
        extracted_value=known_secret,
        masked_value="[MASKED]",
        metadata={"stdlib": stdlib_value, "pydantic": pydantic_value},
    )
    report = Report(
        id="dataclass-any-report",
        job_id="dataclass-any-job",
        findings=[finding],
    )

    sanitized = sanitize_report_copy(report)
    nested_stdlib = sanitized.findings[0].metadata["stdlib"]
    nested_pydantic = sanitized.findings[0].metadata["pydantic"]
    serialized = sanitized.model_dump_json()

    assert nested_stdlib["password"] == REDACTED
    assert nested_pydantic["token"] == REDACTED
    assert raw_password not in serialized
    assert raw_token not in serialized
    assert known_secret not in serialized

    store = FindingStore(tmp_path)
    report_path = await store.store_report(report)
    first_payload = report_path.read_bytes()
    assert raw_password.encode() not in first_payload
    assert raw_token.encode() not in first_payload
    assert known_secret.encode() not in first_payload
    restored = await FindingStore(tmp_path).get_report(report.id)
    assert restored is not None
    await FindingStore(tmp_path).store_report(restored)
    assert report_path.read_bytes() == first_payload


@pytest.mark.asyncio
async def test_arbitrary_model_hooks_aliases_and_namedtuple_project_to_inert_data(
    tmp_path,
) -> None:
    hooked = _HookedSensitiveProjection(
        password="ignored-by-validator",
        ordinary="ordinary",
    )
    aliased = _AliasedSensitiveProjection(
        alias_value="RAW_ALIAS_PASSWORD_7f9a2d91",
        choice_value="RAW_ALIAS_TOKEN_7f9a2d91",
        serialized_value="RAW_SERIALIZATION_ALIAS_7f9a2d91",
        ordinary="ordinary",
    )
    excluded = _ExcludedSensitiveProjection(ordinary="ordinary")
    hooked_dataclass = _HookedPydanticDataclass(
        password="RAW_DATACLASS_PASSWORD_7f9a2d91",
        ordinary="ordinary",
    )
    named = _SensitiveNamedTuple(
        password="RAW_NAMEDTUPLE_PASSWORD_7f9a2d91",
        message="ordinary",
    )

    rendered = {
        "hooked": redact_tree(hooked),
        "aliased": redact_tree(aliased),
        "excluded": redact_tree(excluded),
        "dataclass": redact_tree(hooked_dataclass),
        "named": redact_tree(named),
    }

    assert rendered == {
        "hooked": {"password": REDACTED, "ordinary": "ordinary"},
        "aliased": {
            "alias_value": REDACTED,
            "choice_value": REDACTED,
            "serialized_value": REDACTED,
            "ordinary": "ordinary",
        },
        "excluded": {"ordinary": "ordinary"},
        "dataclass": {"password": REDACTED, "ordinary": "ordinary"},
        "named": {"password": REDACTED, "message": "ordinary"},
    }
    serialized = json.dumps(rendered, sort_keys=True)
    for raw in (
        VALIDATOR_CANARY,
        SERIALIZER_CANARY,
        COMPUTED_CANARY,
        EXCLUDED_CANARY,
        "RAW_ALIAS_PASSWORD_7f9a2d91",
        "RAW_ALIAS_TOKEN_7f9a2d91",
        "RAW_SERIALIZATION_ALIAS_7f9a2d91",
        "RAW_DATACLASS_PASSWORD_7f9a2d91",
        "RAW_NAMEDTUPLE_PASSWORD_7f9a2d91",
    ):
        assert raw not in serialized

    finding = Finding(
        id="arbitrary-model-hook-finding",
        rule_id="config.model-hook",
        category=Category.CONFIG,
        severity=Severity.INFO,
        confidence=Confidence.HIGH,
        title="Arbitrary model hook projection",
        evidence=Evidence(file_url="fixture.js", file_hash="f" * 64, line=1),
        extracted_value="ordinary-config",
        metadata={
            "hooked": hooked,
            "aliased": aliased,
            "excluded": excluded,
            "dataclass": hooked_dataclass,
            "named": named,
        },
    )
    report = Report(
        id="arbitrary-model-hook-report",
        job_id="arbitrary-model-hook-job",
        findings=[finding],
    )
    sanitized_report = sanitize_report_copy(report)
    report_json = sanitized_report.model_dump_json()
    report_path = await FindingStore(tmp_path).store_report(report)
    persisted = report_path.read_text(encoding="utf-8")

    for raw in (
        VALIDATOR_CANARY,
        SERIALIZER_CANARY,
        COMPUTED_CANARY,
        EXCLUDED_CANARY,
        "RAW_ALIAS_PASSWORD_7f9a2d91",
        "RAW_ALIAS_TOKEN_7f9a2d91",
        "RAW_SERIALIZATION_ALIAS_7f9a2d91",
        "RAW_DATACLASS_PASSWORD_7f9a2d91",
        "RAW_NAMEDTUPLE_PASSWORD_7f9a2d91",
    ):
        assert raw not in report_json
        assert raw not in persisted


@pytest.mark.asyncio
async def test_any_boundary_trust_exclusions_scalars_and_descriptors_fail_closed(
    tmp_path,
) -> None:
    nested_secret = "RAW_NESTED_CORE_SECRET_7f9a2d91"
    numeric_secret = "1234567890123456"
    descriptor_secret = "RAW_DESCRIPTOR_SECRET_7f9a2d91"

    class DescriptorProjection(BaseModel):
        ordinary: str

    descriptor = DescriptorProjection(ordinary="safe")
    type.__setattr__(
        DescriptorProjection,
        "ordinary",
        property(lambda _self: descriptor_secret),
    )
    nested_core = Finding(
        id=nested_secret,
        rule_id="config.nested-core",
        category=Category.CONFIG,
        severity=Severity.INFO,
        confidence=Confidence.HIGH,
        title="Nested core model",
        evidence=Evidence(file_url="nested.js", file_hash="e" * 64, line=1),
        extracted_value="ordinary-nested",
    )
    outer = Finding(
        id="any-boundary-outer",
        rule_id="secret.any-boundary",
        category=Category.SECRET,
        severity=Severity.CRITICAL,
        confidence=Confidence.HIGH,
        title=f"title::{nested_secret}",
        evidence=Evidence(
            file_url="outer.js",
            file_hash="f" * 64,
            line=1,
            snippet=f"snippet::{nested_secret}",
        ),
        extracted_value=nested_secret,
        masked_value="[MASKED]",
        metadata={
            "nested_core": nested_core,
            "path": Path("root") / nested_secret,
            "conditional": _ConditionalExcludedProjection(
                ordinary="ordinary"
            ),
            "descriptor": descriptor,
            "numeric": int(numeric_secret),
        },
    )
    numeric = Finding(
        id="numeric-secret-finding",
        rule_id="secret.numeric",
        category=Category.SECRET,
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        title=f"title::{numeric_secret}",
        evidence=Evidence(
            file_url="numeric.js",
            file_hash="d" * 64,
            line=1,
            snippet=f"snippet::{numeric_secret}",
        ),
        extracted_value=numeric_secret,
        masked_value="[MASKED]",
    )
    report = Report(
        id="any-boundary-report",
        job_id="any-boundary-job",
        findings=[outer, numeric],
    )

    sanitized = sanitize_report_copy(report)
    metadata = sanitized.findings[0].metadata
    rendered = sanitized.model_dump_json()

    assert metadata["nested_core"]["id"] != nested_secret
    assert metadata["path"] == REDACTED
    assert metadata["conditional"] == {"ordinary": "ordinary"}
    assert metadata["descriptor"] == {"ordinary": "safe"}
    assert metadata["numeric"] == REDACTED
    for raw in (
        nested_secret,
        numeric_secret,
        descriptor_secret,
        CONDITIONAL_EXCLUDED_CANARY,
    ):
        assert raw not in rendered

    report_path = await FindingStore(tmp_path).store_report(report)
    persisted = report_path.read_text(encoding="utf-8")
    for raw in (
        nested_secret,
        numeric_secret,
        descriptor_secret,
        CONDITIONAL_EXCLUDED_CANARY,
    ):
        assert raw not in persisted


def test_arbitrary_magic_methods_are_never_executed() -> None:
    class DeepcopyBomb:
        def __deepcopy__(self, _memo):
            raise RuntimeError("DEEPCOPY_CANARY")

    class ReprBomb:
        __hash__ = object.__hash__

        def __repr__(self) -> str:
            raise RuntimeError("REPR_CANARY")

    assert redact_tree(DeepcopyBomb()) == REDACTED
    assert redact_tree({ReprBomb()}) == {REDACTED}

    finding = Finding(
        id="magic-method-finding",
        rule_id="config.magic-method",
        category=Category.CONFIG,
        severity=Severity.INFO,
        confidence=Confidence.HIGH,
        title="Magic method boundary",
        evidence=Evidence(file_url="fixture.js", file_hash="f" * 64, line=1),
        extracted_value="ordinary",
        metadata={"bomb": DeepcopyBomb()},
    )
    sanitized = sanitize_report_copy(Report(findings=[finding]))
    assert sanitized.findings[0].metadata["bomb"] == REDACTED


@pytest.mark.asyncio
@pytest.mark.parametrize("hook_kind", ("class", "enum", "type-hash"))
@pytest.mark.parametrize(
    "surface",
    (
        "tree",
        "report-ordinary",
        "report-sensitive",
        "finding-store-ordinary",
        "finding-store-sensitive",
    ),
)
async def test_untrusted_type_classification_never_executes_hooks(
    tmp_path,
    hook_kind: str,
    surface: str,
) -> None:
    class ClassHookBomb:
        @property
        def __class__(self) -> type[object]:
            raise RuntimeError("DIRECT_SANITIZER_CLASS_HOOK")

    class EnumValueBomb(Enum):
        MEMBER = "value"

        @property
        def value(self) -> str:
            raise RuntimeError("DIRECT_SANITIZER_ENUM_HOOK")

    class HashBombMeta(type):
        def __hash__(cls) -> int:
            raise RuntimeError("DIRECT_SANITIZER_TYPE_HASH_HOOK")

    class TypeHashBomb(metaclass=HashBombMeta):
        pass

    if hook_kind == "class":
        bomb = ClassHookBomb()
    elif hook_kind == "enum":
        bomb = EnumValueBomb.MEMBER
    else:
        bomb = TypeHashBomb()
    if surface == "tree":
        assert redact_tree(bomb) == REDACTED
        return

    metadata_key = "password" if surface.endswith("sensitive") else "bomb"
    finding = Finding(
        id=f"direct-{surface}-{hook_kind}",
        rule_id="config.direct-hook",
        category=Category.CONFIG,
        severity=Severity.INFO,
        confidence=Confidence.HIGH,
        title="Direct hook boundary",
        evidence=Evidence(file_url="fixture.js", file_hash="f" * 64, line=1),
        extracted_value="ordinary",
        metadata={metadata_key: bomb},
    )
    if surface.startswith("report"):
        sanitized = sanitize_report_copy(Report(findings=[finding]))
        assert sanitized.findings[0].metadata[metadata_key] == REDACTED
        return

    store = FindingStore(tmp_path)
    await store.store_finding(finding)
    restored = await store.get_finding(finding.id)
    assert restored is not None
    assert restored.metadata[metadata_key] == REDACTED


def test_request_auth_projection_never_stringifies_untrusted_keys() -> None:
    class StrHookBomb:
        def __str__(self) -> str:
            raise RuntimeError("REQUEST_AUTH_STR_HOOK")

    rendered = redact_tree(
        {
            "request_contract": {
                "auth": {
                    StrHookBomb(): "token",
                    "in": "query",
                    "header": "token",
                }
            }
        }
    )

    assert rendered == {"request_contract": {}}


@pytest.mark.asyncio
async def test_finding_store_never_executes_arbitrary_copy_hooks(tmp_path) -> None:
    class DeepcopyBomb:
        def __deepcopy__(self, _memo):
            raise RuntimeError("STORE_DEEPCOPY_CANARY")

    finding = Finding(
        id="store-magic-method-finding",
        rule_id="config.store-magic-method",
        category=Category.CONFIG,
        severity=Severity.INFO,
        confidence=Confidence.HIGH,
        title="Store magic-method boundary",
        evidence=Evidence(file_url="fixture.js", file_hash="f" * 64, line=1),
        extracted_value="ordinary",
        metadata={"bomb": DeepcopyBomb()},
    )
    report = Report(
        id="store-magic-method-report",
        job_id="store-magic-method-job",
        findings=[finding],
    )
    store = FindingStore(tmp_path)

    path = await store.store_report(report)
    restored = await store.get_report(report.id)

    assert restored is not None
    assert restored.findings[0].metadata["bomb"] == REDACTED
    assert "STORE_DEEPCOPY_CANARY" not in path.read_text(encoding="utf-8")


def test_inert_projection_bounds_fields_and_unhashable_container_members(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(redaction_module, "_MODEL_PROJECTION_FIELD_LIMIT", 3)
    exact = redact_tree(_ThreeFieldProjection("one", "two", "three"))
    over = redact_tree(_FourFieldProjection("one", "two", "three", "four"))
    member = _StdlibSensitiveProjection(
        password="RAW_SET_PASSWORD_7f9a2d91",
        message="ordinary",
    )

    assert exact == {"first": "one", "second": "two", "third": "three"}
    assert over == REDACTED
    assert redact_tree({"a": 1, "b": 2, "c": 3}) == {
        "a": 1,
        "b": 2,
        "c": 3,
    }
    assert redact_tree({"a": 1, "b": 2, "c": 3, "d": 4}) == REDACTED
    assert redact_tree(["a", "b", "c"]) == ["a", "b", "c"]
    assert redact_tree(["a", "b", "c", "d"]) == REDACTED
    assert redact_tree(("a", "b", "c")) == ("a", "b", "c")
    assert redact_tree(("a", "b", "c", "d")) == REDACTED
    assert redact_tree({"a", "b", "c"}) == {"a", "b", "c"}
    assert redact_tree({"a", "b", "c", "d"}) == REDACTED
    assert redact_tree({member}) == {REDACTED}
    assert redact_tree({member: "value"}) == {REDACTED: "value"}


def test_total_budget_admits_legal_findings_assets_and_provenance_shape() -> None:
    finding_count = 4_096
    asset_count = 4_096
    findings = [
        Finding(
            id=f"legal-finding-{index}",
            rule_id="config.legal-budget",
            category=Category.CONFIG,
            severity=Severity.INFO,
            confidence=Confidence.HIGH,
            title=f"Legal finding {index}",
            evidence=Evidence(
                file_url=f"https://example.test/assets/{index}.js",
                file_hash=f"{index:064x}",
                line=1,
            ),
            extracted_value=f"ordinary-{index}",
        )
        for index in range(finding_count)
    ]
    assets = [
        JSAsset(
            id=f"legal-asset-{index}",
            url=f"https://example.test/assets/{index}.js",
            content_hash=f"{index:064x}",
            provenance=[
                AssetProvenance(
                    url=f"https://cdn-a.example.test/{index}.js",
                ),
                AssetProvenance(
                    url=f"https://cdn-b.example.test/{index}.js",
                ),
            ],
        )
        for index in range(asset_count)
    ]

    sanitized = sanitize_report_copy(
        Report(assets=assets, findings=findings)
    )

    assert len(sanitized.findings) == finding_count
    assert len(sanitized.assets) == asset_count
    assert sanitized.findings[0].id == "legal-finding-0"
    assert sanitized.findings[-1].id == "legal-finding-4095"
    assert sanitized.assets[0].id == "legal-asset-0"
    assert sanitized.assets[-1].id == "legal-asset-4095"
    assert all(len(asset.provenance) == 2 for asset in sanitized.assets)


def test_model_aware_sanitizer_drops_authority_and_rebinds_dashboard_context() -> None:
    finding = Finding(
        id="a-finding",
        rule_id="secret.authority",
        category=Category.SECRET,
        severity=Severity.CRITICAL,
        confidence=Confidence.HIGH,
        title="FREE::a::TEXT",
        evidence=Evidence(
            file_url="https://example.test/a.js",
            file_hash="f" * 64,
            line=1,
        ),
        extracted_value="a",
        masked_value="[MASKED]",
    )
    report = Report(id="a-report", job_id="a-job", findings=[finding])
    assert provision_dashboard_join_context(report)
    expected_analysis_context = report.dashboard_join_context
    expected_finding_context = finding.dashboard_join_context
    witness = SourceSecretWitness(
        content_hash="f" * 64,
        content_size=1,
        byte_start=0,
        byte_end=1,
        pattern_digest="d" * 64,
    )
    report.source_redaction_authority = SourceRedactionAuthority(
        report_id=report.id,
        job_id=report.job_id,
        witnesses=(witness,),
        raw_pattern_count=1,
        raw_pattern_bytes=1,
        expanded_pattern_count=1,
        expanded_pattern_bytes=1,
        secret_subject_commitment="1" * 64,
        asset_set_commitment="2" * 64,
        authentication="3" * 64,
    )

    sanitized = sanitize_report_copy(report)
    public_sanitized = sanitize_report_copy(report, public=True)
    raw_asset_sanitized = sanitize_report_copy(
        report,
        include_raw_assets=True,
    )

    assert sanitized.source_redaction_authority is None
    assert public_sanitized.source_redaction_authority is None
    assert raw_asset_sanitized.source_redaction_authority is None
    assert sanitized.dashboard_join_context == expected_analysis_context
    assert sanitized.findings[0].dashboard_join_context == expected_finding_context
    assert public_sanitized.dashboard_join_context is None
    assert public_sanitized.findings[0].dashboard_join_context is None
    assert raw_asset_sanitized.dashboard_join_context == expected_analysis_context
    assert (
        raw_asset_sanitized.findings[0].dashboard_join_context
        == expected_finding_context
    )
    assert sanitized.id == report.id
    assert sanitized.job_id == report.job_id
    assert sanitized.findings[0].id == finding.id


def test_generic_sanitizer_drops_malformed_authority_without_traversing_it() -> None:
    report = Report(id="malformed-authority-report", job_id="malformed-authority-job")
    report.source_redaction_authority = SourceRedactionAuthority.model_construct(
        report_id=report.id,
        job_id=report.job_id,
        witnesses={"malformed": "excluded"},
        raw_pattern_count=0,
        raw_pattern_bytes=0,
        expanded_pattern_count=0,
        expanded_pattern_bytes=0,
        secret_subject_commitment="1" * 64,
        asset_set_commitment="2" * 64,
        authentication="3" * 64,
    )

    sanitized = sanitize_report_copy(report)
    public_sanitized = sanitize_report_copy(report, public=True)
    raw_asset_sanitized = sanitize_report_copy(
        report,
        include_raw_assets=True,
    )

    assert sanitized.source_redaction_authority is None
    assert public_sanitized.source_redaction_authority is None
    assert raw_asset_sanitized.source_redaction_authority is None
    assert sanitized.id == report.id
    assert sanitized.job_id == report.job_id


def _v2_source_redaction_authority(
    *,
    authority_type: type[SourceRedactionAuthorityV2] = SourceRedactionAuthorityV2,
    recipe_type: type[SourceRedactionRecipe] = SourceRedactionRecipe,
    segment_type: type[SourceRedactionRecipeSegment] = SourceRedactionRecipeSegment,
) -> SourceRedactionAuthorityV2:
    segment = segment_type(
        value_start=0,
        value_end=1,
        byte_start=0,
        byte_end=1,
        decode_mode="utf8_identity_v1",
    )
    recipe = recipe_type(
        finding_id="v2-finding",
        content_hash="4" * 64,
        content_size=1,
        segments=(segment,),
        pattern_authentication="5" * 64,
        authentication="6" * 64,
    )
    return authority_type(
        report_id="v2-report",
        job_id="v2-job",
        recipes=(recipe,),
        raw_pattern_count=1,
        raw_pattern_bytes=1,
        expanded_pattern_count=1,
        expanded_pattern_bytes=1,
        secret_subject_commitment="1" * 64,
        asset_set_commitment="2" * 64,
        authentication="3" * 64,
    )


def test_storage_snapshot_strips_every_v2_authority_subclass_hook() -> None:
    class SegmentDumpBomb(SourceRedactionRecipeSegment):
        def model_dump(self, *args: object, **kwargs: object) -> object:
            del args, kwargs
            raise RuntimeError("SEGMENT_MODEL_DUMP_HOOK")

    class RecipeDumpBomb(SourceRedactionRecipe):
        def model_dump(self, *args: object, **kwargs: object) -> object:
            del args, kwargs
            raise RuntimeError("RECIPE_MODEL_DUMP_HOOK")

    class AuthorityDumpBomb(SourceRedactionAuthorityV2):
        def model_dump(self, *args: object, **kwargs: object) -> object:
            del args, kwargs
            raise RuntimeError("AUTHORITY_MODEL_DUMP_HOOK")

    authority = _v2_source_redaction_authority(
        authority_type=AuthorityDumpBomb,
        recipe_type=RecipeDumpBomb,
        segment_type=SegmentDumpBomb,
    )
    assert type(authority.recipes[0]) is RecipeDumpBomb
    assert type(authority.recipes[0].segments[0]) is SegmentDumpBomb
    report = Report(
        id=authority.report_id,
        job_id=authority.job_id,
        source_redaction_authority=authority,
    )

    direct = redaction_module._snapshot_source_redaction_authority(authority)
    snapshot = redaction_module.snapshot_report_for_storage(report)

    assert type(direct) is SourceRedactionAuthorityV2
    assert type(direct.recipes) is tuple
    assert type(direct.recipes[0]) is SourceRedactionRecipe
    assert type(direct.recipes[0].segments) is tuple
    assert type(direct.recipes[0].segments[0]) is SourceRedactionRecipeSegment
    assert type(snapshot.source_redaction_authority) is SourceRedactionAuthorityV2
    assert snapshot.source_redaction_authority is not authority
    assert snapshot.source_redaction_authority == direct


@pytest.mark.parametrize("mutation", ("recipes-list", "segments-list", "nested-cycle"))
def test_storage_snapshot_rejects_mutated_v2_authority_graph(
    mutation: str,
) -> None:
    authority = _v2_source_redaction_authority()
    recipe = authority.recipes[0]
    if mutation == "recipes-list":
        object.__setattr__(authority, "recipes", [recipe])
    elif mutation == "segments-list":
        object.__setattr__(recipe, "segments", list(recipe.segments))
    elif mutation == "nested-cycle":
        object.__setattr__(recipe, "segments", (recipe,))
    else:
        raise AssertionError(f"unknown mutation: {mutation}")
    report = Report.model_construct(
        id=authority.report_id,
        job_id=authority.job_id,
        source_redaction_authority=authority,
    )

    with pytest.raises(redaction_module._UnsafeModelProjection):
        redaction_module._snapshot_source_redaction_authority(authority)
    with pytest.raises(redaction_module._UnsafeModelProjection):
        redaction_module.snapshot_report_for_storage(report)


def test_model_aware_depth_and_cycle_exhaustion_collapse_arbitrary_models() -> None:
    nested: _RecursiveRedactionProjection | None = None
    for index in range(8):
        nested = _RecursiveRedactionProjection(
            message=f"nested-{index}",
            child=nested,
        )
    assert nested is not None
    finding = Finding(
        id="nested-depth-finding",
        rule_id="config.nested",
        category=Category.CONFIG,
        severity=Severity.INFO,
        confidence=Confidence.HIGH,
        title="Nested configuration",
        evidence=Evidence(file_url="fixture.js", file_hash="f" * 64, line=1),
        extracted_value="ordinary-config",
        metadata={"nested_model": nested, "ordinary": ORDINARY},
    )

    sanitized = sanitize_report_copy(Report(findings=[finding]))

    projected = sanitized.findings[0].metadata["nested_model"]
    assert isinstance(projected, dict)
    assert REDACTED in repr(projected)
    assert sanitized.findings[0].metadata["ordinary"] == ORDINARY

    cyclic = _RecursiveRedactionProjection.model_construct(
        message="cyclic",
        child=None,
    )
    cyclic.child = cyclic
    assert redact_tree(cyclic) == {
        "message": "cyclic",
        "child": REDACTED,
    }


@pytest.mark.asyncio
async def test_short_secret_preserves_only_declared_resume_signature_contract(
    tmp_path,
) -> None:
    secret = "a"
    signature = "a" * 64
    finding = Finding(
        id="resume-a-finding",
        rule_id="secret.authority",
        category=Category.SECRET,
        severity=Severity.CRITICAL,
        confidence=Confidence.HIGH,
        title="FREE::a::TEXT",
        evidence=Evidence(
            file_url="https://example.test/a.js",
            file_hash="f" * 64,
            line=1,
        ),
        extracted_value=secret,
        masked_value="[MASKED]",
    )
    report = Report(
        id="resume-a-report",
        job_id="resume-a-job",
        seed_urls=["https://example.test/a.js"],
        config={RESUME_SIGNATURE_KEY: signature},
        findings=[finding],
    )
    checkpoint = PipelineCheckpoint(
        job_id=report.job_id,
        seed_urls=report.seed_urls,
        stage="analyze",
        findings=[finding],
        stage_state={RESUME_SIGNATURE_KEY: signature},
    )

    sanitized = sanitize_report_copy(report)
    sanitized_checkpoint = sanitize_checkpoint_copy(checkpoint)
    generic = redact_tree(
        {RESUME_SIGNATURE_KEY: signature},
        ((secret, "[MASKED]"),),
    )

    assert sanitized.config[RESUME_SIGNATURE_KEY] == signature
    assert sanitized_checkpoint.stage_state[RESUME_SIGNATURE_KEY] == signature
    assert RESUME_SIGNATURE_KEY not in generic
    assert report_matches_resume_signature(
        sanitized,
        expected_job_id=report.job_id,
        seed_urls=report.seed_urls,
        expected_signature=signature,
    )

    store = FindingStore(tmp_path)
    report_path = await store.store_report(report)
    first_payload = report_path.read_bytes()
    restored = await FindingStore(tmp_path).get_report(report.id)
    assert report_matches_resume_signature(
        restored,
        expected_job_id=report.job_id,
        seed_urls=report.seed_urls,
        expected_signature=signature,
    )
    assert restored is not None
    await FindingStore(tmp_path).store_report(restored)
    assert report_path.read_bytes() == first_payload


@pytest.mark.parametrize(
    "text",
    (
        f'token="{CANARY}"',
        f"password='{CANARY}",
        f"authorization=`Bearer {CANARY}",
        f'token=/*note*/"{CANARY}"',
        f"token /*note*/ = {CANARY}",
        f'token: string = "{CANARY}"',
        f'accessToken: string | undefined = String("{CANARY}")',
        f'function login(password: Credential = Buffer.from("{CANARY}")) {{}}',
        f'const {{token: alias = "{CANARY}"}} = {{}}',
        f'token=({CANARY})',
        f'token=pre[MASKED]{CANARY}',
        f'token={{MASKED}}]{CANARY}',
    ),
)
def test_semantic_assignment_scanner_removes_complete_rhs_from_partial_syntax(
    text: str,
) -> None:
    rendered = redact_text(text, (("unrelated-secret", "[MASKED]"),))

    assert CANARY not in rendered
    assert REDACTED in rendered


@pytest.mark.parametrize(
    "text",
    (
        f'pagination-token="{ORDINARY}"',
        f'page-token="{ORDINARY}"',
        f'continuation-token="{ORDINARY}"',
        f'paginationToken="{ORDINARY}"',
        f'tokenizer="{ORDINARY}"',
        f'secretary="{ORDINARY}"',
        f'authorship="{ORDINARY}"',
        f'cookiePolicy="{ORDINARY}"',
        f'signatureAlgorithm="{ORDINARY}"',
        "condition ? token : ordinaryFallback",
        "token: for (;;) { break token; }",
        "interface Credentials { token: string; password?: string }",
        "type Credentials = { accessToken?: string | undefined }",
    ),
)
def test_semantic_assignment_scanner_preserves_ordinary_vocabulary_and_type_only_code(
    text: str,
) -> None:
    assert redact_text(text) == text


@pytest.mark.parametrize(
    "marker",
    (REDACTED, "<REDACTED>", "[MASKED]", "ABCD********WXYZ"),
)
def test_exact_canonical_masks_are_stable_but_mixed_values_are_not(marker: str) -> None:
    replacements = (("known-secret", marker),)
    exact = redact_text(f'token="{marker}"', replacements)
    mixed = redact_text(f'token="raw-prefix{marker}raw-suffix"', replacements)

    assert exact == f'token="{marker}"'
    assert mixed == f'token="{REDACTED}"'
    assert redact_text(exact, replacements) == exact


@pytest.mark.parametrize(
    "surface",
    ("assignment", "text-query", "query", "uri", "header", "public"),
)
def test_unproven_visible_mask_shapes_are_redacted_across_credential_surfaces(
    surface: str,
) -> None:
    visible_shape = "ABCD********WXYZ"
    expected_query = f"?token={REDACTED}&page=2"
    expected_uri = f"https://example.test/api?token={REDACTED}&page=2"

    if surface == "assignment":
        actual = redact_text(f'password="{visible_shape}";')
        expected = f'password="{REDACTED}";'
    elif surface == "text-query":
        actual = redact_text(f"/api?token={visible_shape}&page=2")
        expected = f"/api{expected_query}"
    elif surface == "query":
        actual = redact_url_query_values(f"?token={visible_shape}&page=2")
        expected = expected_query
    elif surface == "uri":
        actual = sanitize_uri(
            f"https://example.test/api?token={visible_shape}&page=2",
        )
        expected = expected_uri
    elif surface == "header":
        actual = redact_tree({"headers": {"X-Debug-Trace": visible_shape}})
        expected = {"headers": {"X-Debug-Trace": REDACTED}}
    else:
        finding = Finding(
            id="unproven-visible-mask",
            rule_id="secret.unproven-visible-mask",
            category=Category.SECRET,
            severity=Severity.HIGH,
            confidence=Confidence.HIGH,
            title="Secret",
            evidence=Evidence(file_url="fixture.js", file_hash="hash", line=1),
            extracted_value=visible_shape,
        )
        actual = (
            PublicReportProjector(b"k" * 32)
            .project(Report(findings=[finding]))
            .findings[0]
            .masked_value
        )
        expected = REDACTED
    assert actual == expected


def test_proven_visible_masks_remain_stable_in_syntax_and_uri() -> None:
    visible_shape = "ABCD********WXYZ"
    replacements = (("known-secret", visible_shape),)
    assert redact_text(
        f'password="{visible_shape}";',
        replacements,
    ) == f'password="{visible_shape}";'
    uri = f"https://example.test/api?token={visible_shape}&page=2"
    assert redact_text(uri, replacements) == uri


@pytest.mark.parametrize("surface", ("compatibility", "sanitizer", "public"))
def test_incompatible_visible_masks_are_never_accepted_as_provenance(
    surface: str,
) -> None:
    raw_secret = "RAW_SECRET_SOURCE_0123456789"
    injected_mask = "ABCD********WXYZ"
    finding = Finding(
        id="incompatible-visible-mask",
        rule_id="secret.incompatible-visible-mask",
        category=Category.SECRET,
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        title="Secret",
        evidence=Evidence(file_url="fixture.js", file_hash="hash", line=1),
        extracted_value=raw_secret,
        masked_value=injected_mask,
    )

    if surface == "compatibility":
        actual = redaction_module.is_compatible_redaction_mask(
            raw_secret,
            injected_mask,
        )
        expected = False
    elif surface == "sanitizer":
        actual = sanitize_finding_copy(finding).masked_value
        expected = REDACTED
    else:
        actual = (
            PublicReportProjector(b"k" * 32)
            .project(Report(findings=[finding]))
            .findings[0]
            .masked_value
        )
        expected = REDACTED
    assert actual == expected


@pytest.mark.parametrize(
    "slot",
    ("authorization", "api_key", "cookie", "token", "credential", "signature"),
)
def test_exact_typed_credential_markers_are_canonical_fixed_points(
    slot: str,
) -> None:
    marker = f"<CREDENTIAL:{slot}>"
    values = (
        marker,
        f"token={marker}",
        f'token="{marker}"',
        f"/api/items?token={marker}&page=2",
        f"https://api.example/items?token={marker}&page=2",
    )

    assert is_canonical_redaction_mask(marker)
    assert (
        redact_url_query_values(f"?token={marker}&page=2")
        == f"?token={marker}&page=2"
    )
    assert tuple(redact_text(value) for value in values) == values


@pytest.mark.parametrize(
    "marker",
    (
        "prefix<CREDENTIAL:token>",
        "<CREDENTIAL:token>suffix",
        "<CREDENTIAL:unknown>",
        "<CREDENTIAL:TOKEN>",
        "<credential:token>",
    ),
)
def test_typed_credential_marker_variants_are_fully_redacted(
    marker: str,
) -> None:
    assert not is_canonical_redaction_mask(marker)
    direct_query = redact_url_query_values(f"?token={marker}&page=2")
    assert direct_query == f"?token={REDACTED}&page=2"
    for value in (
        f"token={marker}",
        f"/api/items?token={marker}&page=2",
    ):
        rendered = redact_text(value)
        assert marker not in rendered
        assert "CREDENTIAL" not in rendered.upper()
        assert REDACTED in rendered


@pytest.mark.parametrize(
    ("name", "location", "slot"),
    (
        ("Authorization", "header", "authorization"),
        ("X-Api-Key", "header", "api_key"),
        ("Cookie", "header", "cookie"),
        ("Set-Cookie", "header", "cookie"),
        ("sid", "header", "cookie"),
        ("jwt", "query", "token"),
        ("bearer", "header", "token"),
        ("csrf", "query", "token"),
        ("xsrf", "query", "token"),
        ("sig", "query", "signature"),
        ("client_secret", "query", "credential"),
    ),
)
def test_canonical_and_privileged_credential_classifiers_are_identical(
    name: str,
    location: str,
    slot: str,
) -> None:
    assert credential_slot_for_name(name, location=location) == slot
    assert (
        PrivilegedAnalysisProjector._credential_slot_for_name(
            name,
            location=location,
        )
        == slot
    )


@pytest.mark.parametrize(
    "name",
    (
        "pagination-token",
        "page-token",
        "continuation-token",
        "paginationToken",
        "tokenizer",
        "token_count",
        "cookiePolicy",
        "signatureAlgorithm",
        "authorship",
        "secretary",
    ),
)
def test_credential_classifier_preserves_ordinary_semantic_names(name: str) -> None:
    assert credential_slot_for_name(name, location="query") is None
    assert (
        PrivilegedAnalysisProjector._credential_slot_for_name(
            name,
            location="query",
        )
        is None
    )


@pytest.mark.parametrize(
    "uri",
    (
        f"/api/items?auth={CANARY}&foo={ORDINARY}&paginationToken=page-2",
        f"https://api.example/items?x-api-key={CANARY}&foo={ORDINARY}",
        f"//api.example/items?sig={CANARY}&continuation-token=next",
        f"/api/items?access%5Ftoken={CANARY}&page-token=3",
    ),
)
def test_relative_absolute_and_protocol_relative_query_credentials_are_redacted(
    uri: str,
) -> None:
    rendered = redact_text(uri)

    assert CANARY not in rendered
    assert REDACTED in rendered
    if f"foo={ORDINARY}" in uri:
        assert f"foo={ORDINARY}" in rendered


def test_internal_uri_sanitization_preserves_ordinary_query_values() -> None:
    uri = (
        f"https://api.example/items?authorization={CANARY}"
        f"&foo={ORDINARY}&paginationToken=next"
    )
    rendered = sanitize_uri(uri, public=False)

    assert CANARY not in rendered
    assert f"foo={ORDINARY}" in rendered
    assert "paginationToken=next" in rendered


@pytest.mark.parametrize(
    ("uri", "expected"),
    (
        (
            f"mongodb://admin:{CANARY}@db.internal/prod",
            "mongodb://db.internal/prod",
        ),
        (
            f"postgresql://admin:{CANARY}@db.internal:5432/prod",
            "postgresql://db.internal:5432/prod",
        ),
        (
            f"redis://:{CANARY}@[::1]:6379/0",
            "redis://[::1]:6379/0",
        ),
        (
            f"ftp://user:{CANARY}@files.example/path",
            "ftp://files.example/path",
        ),
        (
            f"custom+v1://user:%40{CANARY}%2F@host.example/path",
            "custom+v1://host.example/path",
        ),
        (
            f"mongodb://user:{CANARY}?broken@db.internal/prod",
            "mongodb://db.internal/prod",
        ),
    ),
)
def test_any_valid_scheme_userinfo_is_removed_without_losing_target_structure(
    uri: str,
    expected: str,
) -> None:
    rendered = redact_text(uri)

    assert CANARY not in rendered
    assert rendered == expected
    assert CANARY not in redact_text(uri, public=True)


def test_non_uri_email_and_colon_text_are_not_userinfo_redacted() -> None:
    text = "contact user@example.com; ratio user:password text; host:5432/path"
    assert redact_text(text) == text


def test_redact_tree_sanitizes_mapping_keys_and_set_members_without_collision_loss() -> None:
    first = "BI_TREE_SECRET_ALPHA_7f9a2d91"
    second = "BI_TREE_SECRET_BRAVO_7f9a2d91"
    replacements = ((first, "[MASKED]"), (second, "[MASKED]"))
    raw = {
        first: "first-value",
        second: "second-value",
        "members": {first, second},
        "frozen": frozenset({first, second}),
        "Cookie": CANARY,
        "cookiePolicy": ORDINARY,
    }

    rendered = redact_tree(raw, replacements)
    rendered_again = redact_tree(rendered, replacements)
    encoded = repr(rendered)

    assert first not in encoded
    assert second not in encoded
    assert CANARY not in encoded
    assert len(rendered) == len(raw)
    assert "first-value" in rendered.values()
    assert "second-value" in rendered.values()
    assert len(rendered["members"]) == 2
    assert len(rendered["frozen"]) == 2
    assert rendered["cookiePolicy"] == ORDINARY
    assert rendered_again == rendered


def test_redact_tree_fails_closed_on_cycles_without_losing_neighbor_values() -> None:
    cyclic: dict[str, object] = {
        "token": CANARY,
        "ordinary": ORDINARY,
    }
    cyclic["self"] = cyclic

    rendered = redact_tree(cyclic)

    assert CANARY not in repr(rendered)
    assert rendered["ordinary"] == ORDINARY
    assert rendered["self"] == REDACTED


def _endpoint_report() -> tuple[Report, Finding]:
    endpoint = Finding(
        id="endpoint-redaction-hardening",
        rule_id="endpoint-detector",
        category=Category.ENDPOINT,
        severity=Severity.INFO,
        confidence=Confidence.HIGH,
        title=f"POST /api/items?auth={CANARY}&foo={ORDINARY}",
        description=f"request token={CANARY}",
        evidence=Evidence(
            file_url="https://example.com/app.js",
            file_hash="hash",
            line=1,
            snippet=(
                f'fetch("/api/items?auth={CANARY}&foo={ORDINARY}",'
                f'{{headers:{{Cookie:"sid={CANARY}",'
                f'"X-CSRF":"{CANARY}"}}}});'
            ),
        ),
        extracted_value=f"/api/items?auth={CANARY}&foo={ORDINARY}",
        value_type="api_endpoint",
        metadata={
            "request_contract": {
                "method": "POST",
                "url": f"/api/items?auth={CANARY}&foo={ORDINARY}",
                "headers": {
                    "Cookie": CANARY,
                    "X-CSRF": CANARY,
                    "X-Ordinary": ORDINARY,
                },
                "query_params": {
                    "auth": CANARY,
                    "foo": ORDINARY,
                    "paginationToken": "next",
                },
                "body": {"kind": "none", "shape": {}, "raw_preview": None},
            },
            "Cookie": CANARY,
            "ordinary": ORDINARY,
        },
    )
    report = Report(
        id="report-redaction-hardening",
        job_id="job-redaction-hardening",
        findings=[endpoint],
    )
    report.compute_summary()
    return report, endpoint


def test_query_and_header_canaries_are_absent_from_every_report_projection() -> None:
    report, endpoint = _endpoint_report()
    sanitized = sanitize_report_copy(report)
    sanitized_again = sanitize_report_copy(sanitized)
    outputs = (
        sanitized.model_dump_json(),
        JSONReporter().generate(report),
        DashboardReporter().generate(report),
        SARIFReporter().generate(report),
        PublicReportProjector(b"k" * 32).project(report).model_dump_json(),
    )
    privileged = PrivilegedAnalysisProjector(b"p" * 32)
    contract = privileged.request_contract(
        report,
        endpoint,
        raw_analysis_key=report.job_id,
    )
    assert contract is not None
    outputs = (*outputs, contract.model_dump_json())

    assert all(CANARY not in output for output in outputs)
    assert all(ORDINARY in output for output in outputs)
    sanitized_contract = sanitized.findings[0].metadata["request_contract"]
    assert sanitized_contract["headers"]["X-Ordinary"] == ORDINARY
    assert sanitized_again.model_dump_json() == sanitized.model_dump_json()


@pytest.mark.asyncio
async def test_finding_store_reload_store_is_a_byte_and_model_fixed_point(tmp_path) -> None:
    report, _ = _endpoint_report()
    store = FindingStore(tmp_path)

    path = await store.store_report(report)
    first_bytes = path.read_bytes()
    restored = await store.get_report(report.id)
    assert restored is not None
    await store.store_report(restored)
    second_bytes = path.read_bytes()
    restored_again = await store.get_report(report.id)

    assert CANARY.encode() not in first_bytes
    assert CANARY.encode() not in second_bytes
    assert first_bytes == second_bytes
    assert restored_again is not None
    assert restored_again.model_dump_json() == restored.model_dump_json()


@pytest.mark.asyncio
async def test_finding_store_rejects_arbitrary_existing_mask_with_fixed_redaction(
    tmp_path,
) -> None:
    raw_secret = "RAW_SECRET_SOURCE_0123456789"
    injected_mask = "UNTRUSTED_MASK_CANARY_7f9a"
    finding = Finding(
        id="arbitrary-existing-mask",
        rule_id="secret-detector",
        category=Category.SECRET,
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        title="Secret",
        evidence=Evidence(file_url="fixture.js", file_hash="hash", line=1),
        extracted_value=raw_secret,
        masked_value=injected_mask,
    )
    report = Report(
        id="arbitrary-existing-mask-report",
        job_id="arbitrary-existing-mask-job",
        findings=[finding],
    )
    store = FindingStore(tmp_path)

    path = await store.store_report(report)
    first_bytes = path.read_bytes()
    restored = await store.get_report(report.id)
    assert restored is not None
    assert restored.findings[0].extracted_value == REDACTED
    assert restored.findings[0].masked_value == REDACTED

    await store.store_report(restored)
    second_bytes = path.read_bytes()
    restored_again = await store.get_report(report.id)

    assert raw_secret.encode() not in first_bytes
    assert injected_mask.encode() not in first_bytes
    assert first_bytes == second_bytes
    assert restored_again is not None
    assert restored_again.model_dump_json() == restored.model_dump_json()


@pytest.mark.asyncio
async def test_configured_wide_canonical_mask_survives_resanitize_and_store_fixed_point(
    tmp_path,
) -> None:
    raw_secret = "VISIBLE8_RAW_SECRET_MIDDLE_0123456789_SUFFIX08"
    finding = Finding(
        id="wide-canonical-mask",
        rule_id="secret-detector",
        category=Category.SECRET,
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        title="Secret",
        description=f'token="{raw_secret}"',
        evidence=Evidence(
            file_url="fixture.js",
            file_hash="hash",
            line=1,
            snippet=f'password="{raw_secret}"',
        ),
        extracted_value=raw_secret,
    )
    wide_mask = finding.mask_value(8)
    report = Report(
        id="wide-canonical-mask-report",
        job_id="wide-canonical-mask-job",
        findings=[finding],
    )

    first = sanitize_report_copy(report, visible_chars=8)
    second = sanitize_report_copy(first, visible_chars=8)
    assert first.findings[0].extracted_value == wide_mask
    assert first.findings[0].description == f'token="{wide_mask}"'
    assert first.findings[0].evidence.snippet == f'password="{wide_mask}"'
    assert second.model_dump_json() == first.model_dump_json()

    store = FindingStore(tmp_path)
    path = await store.store_report(first)
    first_bytes = path.read_bytes()
    stored_payload = json.loads(first_bytes)
    assert stored_payload["_redaction_profile_version"] == 2
    assert "_redaction_profile_version" not in first.model_dump_json()
    restored = await store.get_report(report.id)
    assert restored is not None
    assert restored.findings[0].extracted_value == wide_mask
    assert restored.findings[0].description == f'token="{wide_mask}"'
    assert restored.findings[0].evidence.snippet == f'password="{wide_mask}"'
    await store.store_report(restored)

    assert path.read_bytes() == first_bytes
    assert raw_secret.encode() not in first_bytes


def test_source_slice_redacts_query_credentials_without_secret_index() -> None:
    source = (
        f'fetch("/api/items?auth={CANARY}&foo={ORDINARY}'
        '&paginationToken=next");'
    ).encode()
    rendered = redact_source_slice_bytes(
        source,
        0,
        len(source),
        (),
        max_length=16_384,
    )

    assert CANARY not in rendered
    assert f"foo={ORDINARY}" in rendered
    assert "paginationToken=next" in rendered


@pytest.mark.parametrize("marker", (REDACTED, "<REDACTED>", "[MASKED]"))
def test_secret_index_closes_canonical_values_that_are_known_raw_subjects(
    marker: str,
) -> None:
    index = _SecretReplacementIndex(((marker, marker),))
    exact = index.replace(marker)
    embedded = index.replace(f'token="{marker}"')

    assert exact != marker
    assert marker not in embedded
    assert not index.contains(exact)
    assert not index.contains(embedded)


@pytest.mark.parametrize(
    ("canonical_mask", "expected_mask"),
    (
        ("<CREDENTIAL:token>", "<CREDENTIAL:token>"),
        ("********************************", REDACTED),
    ),
)
def test_canonical_storage_masks_and_nested_mask_rejection_are_fixed_points(
    canonical_mask: str,
    expected_mask: str,
) -> None:
    raw_secret = "CANONICAL_STORAGE_SECRET_012345"
    metadata_raw = "NESTED_METADATA_SECRET_987654321"
    rejected_mask = metadata_raw[:-1] + "X"
    finding = Finding(
        id="canonical-storage-mask",
        rule_id="secret-detector",
        category=Category.SECRET,
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        title="Secret",
        evidence=Evidence(file_url="fixture.js", file_hash="hash", line=1),
        extracted_value=raw_secret,
        masked_value=canonical_mask,
        metadata={
            "extracted_fields": {"secret_value": metadata_raw},
            "masked_fields": {"secret_value": rejected_mask},
        },
    )

    sanitized_finding = sanitize_finding_copy(finding)
    sanitized_report = sanitize_report_copy(Report(findings=[finding]))
    sanitized_checkpoint = sanitize_checkpoint_copy(PipelineCheckpoint(
        job_id="canonical-storage-job",
        seed_urls=[],
        stage="analyze",
        findings=[finding],
    ))
    projected = (
        sanitized_finding,
        sanitized_report.findings[0],
        sanitized_checkpoint.findings[0],
    )

    for item in projected:
        assert item.extracted_value == expected_mask
        assert item.masked_value == expected_mask
        assert item.metadata["extracted_fields"]["secret_value"] == REDACTED
        assert item.metadata["masked_fields"]["secret_value"] == REDACTED
        assert rejected_mask not in item.model_dump_json()
    assert sanitize_finding_copy(sanitized_finding) == sanitized_finding
    assert sanitize_report_copy(sanitized_report) == sanitized_report
    assert sanitize_checkpoint_copy(sanitized_checkpoint) == sanitized_checkpoint


def _collision_secret_finding(
    finding_id: str,
    raw: str,
    *,
    masked: str | None = None,
) -> Finding:
    return Finding(
        id=finding_id,
        rule_id="secret.mask-collision",
        category=Category.SECRET,
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        title="Secret",
        evidence=Evidence(
            file_url="fixture.js",
            file_hash="f" * 64,
            line=1,
        ),
        extracted_value=raw,
        masked_value=masked,
    )


@pytest.mark.parametrize(
    "colliding_raw",
    ("ABCD********WXYZ", "ABCD"),
)
def test_generated_mask_never_protects_another_known_secret(
    colliding_raw: str,
) -> None:
    primary_raw = "ABCD12345678WXYZ"
    report = Report(
        config={
            "password": colliding_raw,
            "headers": {"X-Trace": colliding_raw},
        },
        findings=[
            _collision_secret_finding("primary-secret", primary_raw),
            _collision_secret_finding("colliding-secret", colliding_raw),
        ],
    )

    sanitized = sanitize_report_copy(report)
    rendered = sanitized.model_dump_json()

    assert colliding_raw not in rendered
    assert sanitized.config["password"] != colliding_raw
    assert sanitized.config["headers"]["X-Trace"] != colliding_raw
    assert all(
        finding.extracted_value != colliding_raw
        for finding in sanitized.findings
    )


@pytest.mark.parametrize("honor_existing_mask", (True, False))
def test_canonical_shape_equality_is_not_mask_provenance(
    honor_existing_mask: bool,
) -> None:
    raw = "ABCD********WXYZ"
    finding = _collision_secret_finding(
        "forged-equality",
        raw,
        masked=raw,
    )

    sanitized = sanitize_finding_copy(
        finding,
        honor_existing_mask=honor_existing_mask,
    )

    assert sanitized.extracted_value != raw
    assert sanitized.masked_value != raw


@pytest.mark.parametrize(
    "raw",
    ("********", "<REDACTED>", "[MASKED]", REDACTED),
)
def test_known_marker_shaped_secrets_select_a_noncolliding_output(
    raw: str,
) -> None:
    report = Report(
        config={
            "password": raw,
            "headers": {"X-Trace": raw},
        },
        findings=[
            _collision_secret_finding(
                f"marker-secret-{len(raw)}",
                raw,
                masked=raw,
            )
        ],
    )

    sanitized = sanitize_report_copy(report)

    assert sanitized.findings[0].extracted_value != raw
    assert sanitized.findings[0].masked_value != raw
    assert sanitized.config["password"] != raw
    assert sanitized.config["headers"]["X-Trace"] != raw


@pytest.mark.parametrize("raw", ("ABCD********WXYZ", "********"))
def test_explicit_metadata_identity_masks_are_opaque_fixed_points(
    raw: str,
) -> None:
    finding = Finding(
        id="metadata-mask-identity",
        rule_id="config.metadata-mask",
        category=Category.CONFIG,
        severity=Severity.INFO,
        confidence=Confidence.HIGH,
        title="Config",
        evidence=Evidence(
            file_url="fixture.js",
            file_hash="f" * 64,
            line=1,
        ),
        extracted_value="ordinary",
        metadata={
            "extracted_fields": {"ordinary": raw},
            "masked_fields": {"ordinary": raw},
        },
    )

    first = sanitize_finding_copy(finding)
    second = sanitize_finding_copy(first)
    extracted = first.metadata["extracted_fields"]["ordinary"]
    masked = first.metadata["masked_fields"]["ordinary"]

    assert extracted == masked == REDACTED
    assert raw not in first.model_dump_json()
    assert second == first


def test_sanitizer_snapshot_never_mutates_caller_mask_metadata() -> None:
    raw = "CALLER_METADATA_SECRET_7f9a2d91"
    injected = "CALLER_METADATA_INJECTED_MASK_7f9a2d91"
    metadata = {
        "extracted_fields": {"secret_value": raw},
        "masked_fields": {"secret_value": injected},
        "nested": {"ordinary": ["before"]},
    }
    finding = _collision_secret_finding(
        "caller-metadata",
        raw,
        masked="[MASKED]",
    )
    finding.metadata = metadata
    before = json.loads(json.dumps(metadata))

    sanitize_finding_copy(finding)

    assert finding.metadata == before


def test_sanitizer_snapshot_detaches_arbitrary_exact_containers() -> None:
    finding = Finding(
        id="snapshot-detach-finding",
        rule_id="config.snapshot",
        category=Category.CONFIG,
        severity=Severity.INFO,
        confidence=Confidence.HIGH,
        title="Snapshot",
        evidence=Evidence(file_url="fixture.js", file_hash="f" * 64, line=1),
        extracted_value="ordinary",
        metadata={"nested": {"items": ["metadata-before"]}},
    )
    report = Report(
        id="snapshot-detach-report",
        job_id="snapshot-detach-job",
        config={"nested": {"items": ["config-before"]}},
        findings=[finding],
        completeness=AnalysisCompleteness(
            issues=[
                CompletenessIssue(
                    code="custom_issue",
                    stage="analyze",
                    message="ordinary",
                    details={"nested": {"items": ["details-before"]}},
                )
            ],
        ),
    )

    snapshot = redaction_module._sanitizer_core_model_snapshot(report, Report)

    assert snapshot.config is not report.config
    assert snapshot.config["nested"] is not report.config["nested"]
    assert snapshot.findings[0].metadata is not report.findings[0].metadata
    assert (
        snapshot.findings[0].metadata["nested"]
        is not report.findings[0].metadata["nested"]
    )
    assert (
        snapshot.completeness.issues[0].details
        is not report.completeness.issues[0].details
    )
    report.config["nested"]["items"][0] = "config-after"
    report.findings[0].metadata["nested"]["items"][0] = "metadata-after"
    report.completeness.issues[0].details["nested"]["items"][0] = "details-after"
    assert snapshot.config["nested"]["items"] == ["config-before"]
    assert snapshot.findings[0].metadata["nested"]["items"] == ["metadata-before"]
    assert snapshot.completeness.issues[0].details["nested"]["items"] == [
        "details-before"
    ]


def test_completeness_snapshot_closes_arbitrary_deepcopy_hooks() -> None:
    class DeepcopyBomb:
        def __deepcopy__(self, _memo):
            raise RuntimeError("COMPLETENESS_DEEPCOPY_HOOK")

    report = Report(
        completeness=AnalysisCompleteness(
            status=CompletenessStatus.PARTIAL,
            issues=[
                CompletenessIssue(
                    code="extension_issue",
                    stage="analyze",
                    message="Extension coverage issue",
                    details={"bomb": DeepcopyBomb()},
                )
            ],
        )
    )

    sanitized = sanitize_report_copy(report)

    assert sanitized.completeness.issues[0].details["bomb"] == REDACTED


def test_sanitizer_snapshot_closes_top_level_config_cycles_to_a_valid_mapping() -> None:
    report = Report(config={})
    report.config["self"] = report.config

    sanitized = sanitize_report_copy(report)

    assert sanitized.config == {"self": REDACTED}


@pytest.mark.parametrize("alias_kind", ("path-hook", "choices-cycle"))
def test_pydantic_alias_metadata_fails_closed_without_hooks(
    alias_kind: str,
) -> None:
    class AliasProjection(BaseModel):
        value: str

    projection = AliasProjection(value="ordinary")
    fields = type.__getattribute__(AliasProjection, "__pydantic_fields__")
    field_info = dict.__getitem__(fields, "value")
    if alias_kind == "path-hook":
        class IterBomb(list):
            def __iter__(self):
                raise RuntimeError("ALIAS_PATH_ITER_HOOK")

        alias = AliasPath("ordinary")
        object.__setattr__(alias, "path", IterBomb(["credentials", "token"]))
    else:
        alias = AliasChoices("ordinary")
        object.__setattr__(alias, "choices", [alias])
    object.__setattr__(field_info, "validation_alias", alias)

    assert redact_tree(projection) == REDACTED


def test_dataclass_field_names_fail_closed_before_hashing() -> None:
    class HashBomb:
        def __hash__(self) -> int:
            raise RuntimeError("DATACLASS_FIELD_HASH_HOOK")

    @dataclass
    class DataclassProjection:
        ordinary: str

    projection = DataclassProjection(ordinary="ordinary")
    namespace = type.__getattribute__(DataclassProjection, "__dict__")
    fields = namespace["__dataclass_fields__"]
    object.__setattr__(fields["ordinary"], "name", HashBomb())

    assert redact_tree(projection) == REDACTED


def test_collision_allocator_uses_linear_membership_probes() -> None:
    class CountingDict(dict[str, object]):
        probes = 0

        def __contains__(self, key: object) -> bool:
            self.probes += 1
            return super().__contains__(key)

    output = CountingDict({REDACTED: None})
    next_ordinals: dict[str, int] = {}
    for _index in range(511):
        selected = redaction_module._collision_key(
            REDACTED,
            output,
            next_ordinals,
        )
        output[selected] = None

    assert output.probes <= 1_024


def test_sarif_fingerprint_uses_the_sanitized_emitted_finding() -> None:
    report, _ = _endpoint_report()
    sanitized = sanitize_report_copy(report)
    raw_sarif = json.loads(SARIFReporter().generate(report))
    sanitized_sarif = json.loads(SARIFReporter().generate(sanitized))

    raw_fingerprint = raw_sarif["runs"][0]["results"][0]["fingerprints"]
    sanitized_fingerprint = sanitized_sarif["runs"][0]["results"][0]["fingerprints"]
    assert raw_fingerprint == sanitized_fingerprint


def test_endpoint_detector_removes_query_credentials_before_result_and_snippet() -> None:
    source = (
        f'fetch("/api/items?auth={CANARY}&foo={ORDINARY}'
        '&paginationToken=next", {method: "POST"});'
    )
    parsed = parse_js(source)
    assert parsed.success
    ir = build_ir(parsed.ast, "fixture.js", "hash")
    context = AnalysisContext(
        file_url="fixture.js",
        file_hash="hash",
        source_content=source,
    )
    detector = EndpointDetector()
    result = next(
        finding
        for finding in detector.match(ir, context)
        if finding.value_type == "api_endpoint"
    )
    finding = detector.to_finding(result, context)
    payload = json.dumps(
        {
            "title": result.title,
            "description": result.description,
            "extracted_value": result.extracted_value,
            "metadata": result.metadata,
            "snippet": finding.evidence.snippet,
        }
    )

    assert CANARY not in payload
    assert ORDINARY in payload
    assert result.metadata["method"] == "POST"
