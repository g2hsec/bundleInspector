"""Bounded, offline B-SECRET normalization of pinned candidate-only outputs.

No credential is verified. Output records contain only source/value digests and
an explicit provider mapping; raw values, filenames and vendor errors are never
returned. The digest denotes the exact emitted value, not a verified credential.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from pathlib import Path
from types import MappingProxyType
from typing import Literal

from pydantic import StrictBool, model_validator

from bundleInspector.reporter.redaction import is_canonical_redaction_mask
from bundleInspector.validation.tool_comparison import Digest, _ClosedModel
from bundleInspector.validation.tool_output_adapters import strict_json

SECRETFINDER_REVISION = "d06119dedd9c1505137d1ec4792d5d5b65c7425d"
TRUFFLEHOG_REVISION = "5a3176fcddc07bed6ee62a84adb613091030b243"
NATIVE_SECRET_ADAPTER = "bundleinspector-secret-candidates-json-v1"
SECRETFINDER_ADAPTER = "secretfinder-candidates-cli-v1"
TRUFFLEHOG_ADAPTER = "trufflehog-filesystem-candidates-jsonl-v1"
MAX_OUTPUT_BYTES = 8 * 1024 * 1024
MAX_RECORDS = 20_000
MAX_VALUE_BYTES = 64 * 1024
MAX_SOURCE_BYTES = 64 * 1024 * 1024
MAX_TOTAL_SOURCE_BYTES = 256 * 1024 * 1024
Provider = Literal[
    "aws", "google", "github", "stripe", "mailgun", "slack", "twilio",
    "square", "facebook", "firebase", "braintree",
]
MatchKind = Literal["exact", "partial_marker", "multipart_ambiguous", "masked"]

NATIVE_PROVIDERS: MappingProxyType[object, Provider] = MappingProxyType({
    "aws_access_key": "aws", "aws_temp_access_key": "aws", "aws_secret_key": "aws",
    "google_api_key": "google", "google_oauth_token": "google",
    "github_pat": "github", "github_oauth": "github", "github_user_token": "github",
    "github_server_token": "github", "github_refresh_token": "github",
    "github_fine_grained_pat": "github",
    "stripe_secret_key": "stripe", "stripe_test_key": "stripe",
    "stripe_restricted_key": "stripe", "stripe_webhook_secret": "stripe",
    "mailgun_api_key": "mailgun", "mailgun_private_key": "mailgun",
    "slack_token": "slack", "slack_webhook": "slack",
    "square_access_token": "square", "square_oauth_secret": "square",
    "square_sandbox_token": "square",
})
SECRETFINDER_PROVIDERS: MappingProxyType[str, Provider] = MappingProxyType({
    "google_api": "google", "google_captcha": "google", "google_oauth": "google",
    "amazon_aws_access_key_id": "aws", "amazon_aws_url": "aws", "amazon_aws_url2": "aws",
    "stripe_standard_api": "stripe", "stripe_restricted_api": "stripe",
    "mailgun_api_key": "mailgun", "twilio_api_key": "twilio",
    "twilio_account_sid": "twilio", "twilio_app_sid": "twilio",
    "square_oauth_secret": "square", "square_access_token": "square",
    "facebook_access_token": "facebook", "firebase": "firebase",
    "paypal_braintree_access_token": "braintree", "github_access_token": "github",
})
# Exact enum names/numbers from the pinned detector_type.proto. No name guessing.
TRUFFLEHOG_PROVIDERS: MappingProxyType[str, tuple[int, Provider]] = MappingProxyType({
    "AWS": (2, "aws"), "Github": (8, "github"), "Slack": (13, "slack"),
    "Square": (14, "square"), "Stripe": (16, "stripe"), "SquareApp": (25, "square"),
    "Twilio": (26, "twilio"), "SlackWebhook": (30, "slack"),
    "Firebase": (33, "firebase"), "Mailgun": (34, "mailgun"),
    "FacebookOAuth": (40, "facebook"), "GoogleOauth2": (69, "google"),
    "GoogleApiKey": (71, "google"), "FirebaseCloudMessaging": (102, "firebase"),
    "BraintreePayments": (828, "braintree"), "TwilioApiKey": (1011, "twilio"),
})
_PARTIAL_MARKERS = frozenset({
    "rsa_private_key", "ssh_dsa_private_key", "ssh_dc_private_key", "pgp_private_block",
})
_DIGEST = re.compile(r"[0-9a-f]{64}\Z")


def adapter_implementation_sha256() -> str:
    return hashlib.sha256(Path(__file__).read_bytes()).hexdigest()


class NativeSecretFlagsV1(_ClosedModel):
    schema_revision: Literal["native-secret-flags-v1"]
    mode: Literal["static-candidates"]
    credential_verification: Literal["disabled"]
    mask_secrets: StrictBool

    @model_validator(mode="after")
    def candidate_output(self) -> NativeSecretFlagsV1:
        if self.mask_secrets:
            raise ValueError("secret_adapter_requires_raw_candidate_input")
        return self


class SecretFinderFlagsV1(_ClosedModel):
    schema_revision: Literal["secretfinder-cli-flags-v1"]
    input_kind: Literal["local-file"]
    output: Literal["cli"]
    credential_verification: Literal["disabled"]
    extract: StrictBool
    burp: StrictBool
    regex_filter: None

    @model_validator(mode="after")
    def local_only(self) -> SecretFinderFlagsV1:
        if self.extract or self.burp:
            raise ValueError("secretfinder_requires_local_file_candidates")
        return self


class TruffleHogFlagsV1(_ClosedModel):
    schema_revision: Literal["trufflehog-filesystem-flags-v1"]
    command: Literal["filesystem"]
    json_output: StrictBool
    json_legacy: StrictBool
    no_verification: StrictBool
    no_update: StrictBool
    only_verified: StrictBool
    filter_unverified: StrictBool
    results: Literal["verified,unverified,unknown,filtered_unverified"]

    @model_validator(mode="after")
    def candidate_only(self) -> TruffleHogFlagsV1:
        if (
            not self.json_output or self.json_legacy or not self.no_verification
            or not self.no_update or self.only_verified or self.filter_unverified
        ):
            raise ValueError("trufflehog_requires_unfiltered_no_verification_json")
        return self


class SecretCandidateV1(_ClosedModel):
    source_sha256: Digest
    provider: Provider | None
    value_sha256: Digest
    match_kind: MatchKind

    def key(self) -> tuple[str, str, str, str]:
        return self.source_sha256, self.provider or "unmapped", self.value_sha256, self.match_kind


@dataclass(frozen=True)
class AdaptedSecrets:
    records: tuple[SecretCandidateV1, ...]
    unsupported_kinds: tuple[str, ...]
    ignored_nonsecret_records: int = 0
    metric_capabilities: tuple[str, ...] = (
        "provider_precision", "provider_recall", "public_config_false_positives",
    )


def _inputs(data: bytes, sources: dict[str, str]) -> None:
    if type(data) is not bytes or len(data) > MAX_OUTPUT_BYTES:
        raise ValueError("secret_output_size_limit")
    if type(sources) is not dict or not 1 <= len(sources) <= 256:
        raise ValueError("invalid_secret_source_manifest")
    if any(
        type(name) is not str or not 1 <= len(name) <= 4096
        or any(character in name for character in "\r\n\x00")
        or type(digest) is not str or _DIGEST.fullmatch(digest) is None
        for name, digest in sources.items()
    ):
        raise ValueError("invalid_secret_source_manifest")


def _source(filename: object, sources: dict[str, str]) -> str:
    if type(filename) is not str or filename not in sources:
        raise ValueError("secret_source_not_in_frozen_input")
    return sources[filename]


def _candidate(
    source: str, provider: Provider | None, value: object, kind: MatchKind = "exact",
) -> SecretCandidateV1:
    if type(value) is not str or not value:
        raise ValueError("invalid_secret_candidate")
    encoded = value.encode("utf-8", errors="strict")
    if len(encoded) > MAX_VALUE_BYTES:
        raise ValueError("secret_value_size_limit")
    return SecretCandidateV1(
        source_sha256=source, provider=provider,
        value_sha256=hashlib.sha256(encoded).hexdigest(), match_kind=kind,
    )


def adapt_native_secrets(data: bytes, sources: dict[str, str], *, flags: object) -> AdaptedSecrets:
    """Raw candidate Report JSON only; public-config findings are not secret claims."""
    try:
        _inputs(data, sources)
        NativeSecretFlagsV1.model_validate(flags)
        report = strict_json(data)
        if (
            type(report) is not dict or type(report.get("findings")) is not list
            or report.get("errors") != []
            or type(report.get("completeness")) is not dict
            or report["completeness"].get("status") != "complete"
            or report["completeness"].get("issues") != []
            or len(report["findings"]) > MAX_RECORDS
        ):
            raise ValueError("invalid_native_secret_report")
        records, unsupported, ignored = [], set(), 0
        for finding in report["findings"]:
            if type(finding) is not dict or type(finding.get("category")) is not str:
                raise ValueError("invalid_native_secret_finding")
            if finding["category"] != "secret":
                ignored += 1
                continue
            evidence, metadata = finding.get("evidence"), finding.get("metadata", {})
            if type(evidence) is not dict or type(metadata) is not dict:
                raise ValueError("invalid_native_secret_evidence")
            if evidence.get("original_file_url") or "normalized_evidence" in metadata:
                raise ValueError("native_secret_mapped_source_unsupported")
            source = _source(evidence.get("file_url"), sources)
            if evidence.get("file_hash") != source:
                raise ValueError("native_secret_source_hash_mismatch")
            provider = NATIVE_PROVIDERS.get(finding.get("value_type"))
            if provider is None:
                unsupported.add("unmapped_native_secret_provider")
            value = finding.get("extracted_value")
            kind: MatchKind = "exact"
            if (
                type(value) is str and value == finding.get("masked_value")
                and is_canonical_redaction_mask(value)
            ):
                kind = "masked"
                unsupported.add("native_secret_value_masked")
            records.append(_candidate(source, provider, value, kind))
        return AdaptedSecrets(tuple(records), tuple(sorted(unsupported)), ignored)
    except (ValueError, TypeError, KeyError, OverflowError, RecursionError):
        raise ValueError("invalid_native_secret_output") from None


def adapt_secretfinder(
    data: bytes, sources: dict[str, str], *, flags: object,
    source_bytes: dict[str, bytes] | None = None,
) -> AdaptedSecrets:
    """Parse the pinned CLI's exact source header and TAB-arrow-TAB candidate rows."""
    try:
        _inputs(data, sources)
        SecretFinderFlagsV1.model_validate(flags)
        if type(source_bytes) is not dict or set(source_bytes) != set(sources):
            raise ValueError("secretfinder_requires_frozen_source_bytes")
        total_bytes = 0
        for filename, content in source_bytes.items():
            if type(content) is not bytes or len(content) > MAX_SOURCE_BYTES:
                raise ValueError("secretfinder_source_size_limit")
            total_bytes += len(content)
            if total_bytes > MAX_TOTAL_SOURCE_BYTES:
                raise ValueError("secretfinder_source_size_limit")
            if hashlib.sha256(content).hexdigest() != sources[filename] or not content.isascii():
                # The pinned CLI drops non-ASCII matched characters; stdout
                # cannot reveal that loss. Only authenticated ASCII sources
                # establish lossless exact-value comparison for this adapter.
                raise ValueError("secretfinder_source_not_lossless")
        records: list[SecretCandidateV1] = []
        unsupported: set[str] = set()
        source = None
        seen_sources = set()
        lines = data.decode("ascii").splitlines()
        if len(lines) > MAX_RECORDS + len(sources):
            raise ValueError("secret_output_record_limit")
        for line in lines:
            if line.startswith("[ + ] URL: "):
                filename = line.removeprefix("[ + ] URL: ")
                if filename.lower().startswith(("http:", "https:")):
                    raise ValueError("secretfinder_nonlocal_source")
                source = _source(filename, sources)
                seen_sources.add(filename)
                continue
            if source is None or line.count("\t->\t") != 1:
                raise ValueError("invalid_secretfinder_row")
            name, value = line.split("\t->\t")
            if len(records) >= MAX_RECORDS:
                raise ValueError("secret_output_record_limit")
            provider = SECRETFINDER_PROVIDERS.get(name)
            kind: MatchKind = "partial_marker" if name in _PARTIAL_MARKERS else "exact"
            if provider is None:
                unsupported.add("unmapped_secretfinder_provider")
            if kind != "exact":
                unsupported.add("secretfinder_partial_marker")
            records.append(_candidate(source, provider, value, kind))
        if seen_sources != set(sources):
            raise ValueError("secretfinder_source_coverage_missing")
        return AdaptedSecrets(tuple(records), tuple(sorted(unsupported)))
    except (ValueError, TypeError, KeyError, OverflowError, RecursionError):
        raise ValueError("invalid_secretfinder_output") from None


def adapt_trufflehog(data: bytes, sources: dict[str, str], *, flags: object) -> AdaptedSecrets:
    """Filesystem JSONL with verification disabled and no cached/attempted verification."""
    try:
        _inputs(data, sources)
        TruffleHogFlagsV1.model_validate(flags)
        records: list[SecretCandidateV1] = []
        unsupported: set[str] = set()
        for line in data.splitlines():
            if not line.strip() or len(records) >= MAX_RECORDS:
                raise ValueError("invalid_trufflehog_jsonl")
            value = strict_json(line)
            if (
                type(value) is not dict or value.get("Verified") is not False
                or value.get("VerificationFromCache") is not False
                or value.get("VerificationError", "") != ""
                or type(value.get("SourceType")) is not int or value["SourceType"] != 15
                or type(value.get("DetectorName")) is not str or not value["DetectorName"]
                or len(value["DetectorName"]) > 256 or type(value.get("DetectorType")) is not int
            ):
                raise ValueError("trufflehog_verification_was_not_disabled")
            metadata = value.get("SourceMetadata")
            if type(metadata) is not dict or set(metadata) != {"Data"}:
                raise ValueError("invalid_trufflehog_source_metadata")
            source_data = metadata["Data"]
            if type(source_data) is not dict or set(source_data) != {"Filesystem"}:
                raise ValueError("trufflehog_requires_filesystem_source")
            filesystem = source_data["Filesystem"]
            if type(filesystem) is not dict:
                raise ValueError("invalid_trufflehog_filesystem_source")
            source = _source(filesystem.get("file"), sources)
            detector = TRUFFLEHOG_PROVIDERS.get(value["DetectorName"])
            provider = None
            if detector is not None:
                if type(value.get("DetectorType")) is not int or value["DetectorType"] != detector[0]:
                    raise ValueError("trufflehog_detector_identity_mismatch")
                provider = detector[1]
            else:
                unsupported.add("unmapped_trufflehog_provider")
            raw, raw_v2 = value.get("Raw"), value.get("RawV2")
            if type(raw_v2) is not str or type(raw) is not str:
                raise ValueError("invalid_trufflehog_raw_v2")
            kind: MatchKind = "exact"
            if raw_v2 and raw_v2 != raw:
                # Multipart identifiers cannot be silently equated with one component.
                kind = "multipart_ambiguous"
                unsupported.add("trufflehog_multipart_value")
            records.append(_candidate(source, provider, raw_v2 or raw, kind))
        return AdaptedSecrets(tuple(records), tuple(sorted(unsupported)))
    except (ValueError, TypeError, KeyError, OverflowError, RecursionError):
        raise ValueError("invalid_trufflehog_output") from None
