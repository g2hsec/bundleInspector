"""
SARIF (Static Analysis Results Interchange Format) reporter.

Generates SARIF v2.1.0 compliant output for integration with
GitHub Code Scanning, Azure DevOps, and other CI/CD tools.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterable, Iterator
from contextlib import AbstractContextManager, nullcontext
from typing import TYPE_CHECKING, Any, Protocol, TypedDict, TypeGuard

from bundleInspector import __version__
from bundleInspector.core.finding_identity import stable_finding_fingerprint
from bundleInspector.core.finding_semantics import is_route_inventory_finding
from bundleInspector.core.report_finalizer import (
    normalize_report_completeness,
    warn_reporter_legacy_masking_options,
)
from bundleInspector.core.triage import (
    finding_effective_risk_score,
    finding_effective_risk_tier,
    finding_effective_severity,
)
from bundleInspector.reporter.base import BaseReporter
from bundleInspector.reporter.redaction import sanitize_report_copy
from bundleInspector.reporter.streaming import ProjectedArray, iter_json_chunks
from bundleInspector.storage.models import (
    Category,
    Finding,
    JSAsset,
    Report,
    Severity,
)

if TYPE_CHECKING:
    from bundleInspector.storage.report_source_reader import ReportSourceReader


class _FindingsSource(Protocol):
    @property
    def findings(self) -> Iterable[Finding]: ...


class _FingerprintLookup(Protocol):
    def get(self, key: str, default: str) -> str: ...


class _ArtifactLookup(Protocol):
    def get(self, key: tuple[str, str]) -> int | None: ...


def _valid_coordinate(value: object, *, minimum: int) -> TypeGuard[int]:
    return type(value) is int and minimum <= value <= (1 << 53) - 1


def _flow_point(value: object) -> tuple[str, int, int] | None:
    if not isinstance(value, dict):
        return None
    uri, line, column = value.get("file_url"), value.get("line"), value.get("column")
    if (
        isinstance(uri, str) and uri and _valid_coordinate(line, minimum=1)
        and _valid_coordinate(column, minimum=0) and column < (1 << 53) - 1
    ):
        return uri, line, column
    return None


def _matches_recorded_sink(finding: Finding, anchor: dict[str, Any]) -> bool:
    evidence = finding.evidence
    analyzed = _flow_point(anchor)
    if analyzed is None or anchor.get("file_hash") != evidence.file_hash:
        return False
    primary = (evidence.file_url, evidence.line, evidence.column)
    if analyzed == primary:
        return True
    # JSON places the original position first and retains the analyzed position in
    # normalized_evidence. Both copies must agree with this same recorded sink.
    original = (evidence.original_file_url or analyzed[0], evidence.original_line, evidence.original_column)
    return (
        analyzed == _flow_point(finding.metadata.get("normalized_evidence"))
        and primary == _flow_point(anchor.get("original")) == original
    )


def _recorded_flow_position(
    anchor: object, indexes: _ArtifactLookup,
) -> dict[str, Any] | None:
    """Render one recorded endpoint only when its analyzed file version is unambiguous."""
    if not isinstance(anchor, dict) or anchor.get("coordinate_space") != "analyzed":
        return None
    point = _flow_point(anchor)
    digest = anchor.get("file_hash")
    if point is None or not isinstance(digest, str) or not digest:
        return None
    uri, line, column = point
    index = indexes.get((uri, digest))
    if index is None:
        return None
    artifact = {"uri": uri, "index": index}
    mapped = anchor.get("original")
    if mapped is not None:
        mapped_point = _flow_point(mapped)
        if mapped_point is None:
            return None
        original_uri, line, column = mapped_point
        # The index belongs to the analyzed bytes, even when the displayed URI is identical.
        artifact = {"uri": original_uri}
    return {"artifactLocation": artifact, "region": {"startLine": line, "startColumn": column + 1}}


class _SanitizationSources(TypedDict, total=False):
    source_reader: ReportSourceReader


class SARIFReporter(BaseReporter):
    """
    Generate SARIF v2.1.0 format reports.

    SARIF is the standard format for static analysis results,
    supported by GitHub Code Scanning, Azure DevOps, and many other tools.
    """

    name = "sarif"
    extension = ".sarif"

    # SARIF schema version
    SARIF_VERSION = "2.1.0"
    SARIF_SCHEMA = "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json"

    # Tool information
    TOOL_NAME = "BundleInspector"
    TOOL_FULL_NAME = "BundleInspector JavaScript Security Analyzer"
    TOOL_INFO_URI = "https://github.com/g2hsec/bundleInspector"

    def __init__(
        self, mask_secrets: bool = False, secret_visible_chars: int = 4, *,
        recordwise_redaction: bool = False,
    ):
        # Accepted for configuration compatibility; output always preserves original values.
        # A non-default legacy option is ignored, never silently (OUT-01).
        warn_reporter_legacy_masking_options(type(self).__name__, mask_secrets, secret_visible_chars)
        self.mask_secrets = False
        self.secret_visible_chars = secret_visible_chars
        self.recordwise_redaction = recordwise_redaction

    def generate(self, report: Report) -> str:
        """Generate SARIF report."""
        if self._cacheable_output(report):
            return "".join(self._iter_cached_sarif(report))
        report = self._prepare_report(report)
        sarif = {
            "$schema": self.SARIF_SCHEMA,
            "version": self.SARIF_VERSION,
            "runs": [self._generate_run(report, self._fingerprints(report))],
        }
        return json.dumps(sarif, indent=2, ensure_ascii=False)

    def iter_generate(self, report: Report) -> Iterator[str]:
        # Preserve custom string/run/collection hooks rather than silently
        # bypassing them with the stock per-record projection.
        for method in ("generate", "_generate_run", "_generate_artifacts", "_generate_results"):
            if getattr(type(self), method) is not getattr(SARIFReporter, method) or method in vars(self):
                return iter((self.generate(report),))
        if self._cacheable_output(report):
            return self._iter_cached_sarif(report)
        return self._iter_sarif(report)

    def _cacheable_output(self, report: Report) -> bool:
        return (
            type(self) is SARIFReporter and type(report) is Report
            and type(self.secret_visible_chars) is int
            and type(self.recordwise_redaction) is bool
            and all(getattr(SARIFReporter, name) is method for name, method in _NATIVE_FULL_RUN_HOOKS)
            and not any(name in vars(self) for name in (
                "generate", "iter_generate", "_prepare_report", "_iter_sarif", "_generate_run",
                "_generate_artifacts", "_generate_results", "_build_artifact_index", "_fingerprints",
                "_generate_tool", "_generate_invocation", "_generate_rules", "_generate_taxonomies",
                "_artifact_to_sarif", "_finding_to_result", "_stable_fingerprint",
                "_result_rule_id", "_get_rule_id", "_custom_rule_name", "_severity_to_level",
                "_generate_locations", "_generate_related_locations", "_generate_code_flows",
                "_target_properties",
            ))
        )

    def _output_revision(self) -> tuple[object, ...]:
        return (
            "sarif-render-v1", self.secret_visible_chars, self.recordwise_redaction,
            self.SARIF_SCHEMA, self.SARIF_VERSION, self.TOOL_NAME, self.TOOL_FULL_NAME,
            self.TOOL_INFO_URI, __version__, normalize_report_completeness, iter_json_chunks,
            sanitize_report_copy,
            Report.model_copy, finding_effective_severity, finding_effective_risk_tier,
            finding_effective_risk_score, is_route_inventory_finding, stable_finding_fingerprint,
            tuple(getattr(SARIFReporter, name) for name in (
                "_prepare_report", "_iter_sarif", "_build_artifact_index", "_fingerprints",
                "_generate_tool", "_generate_invocation", "_generate_rules", "_generate_taxonomies",
                "_artifact_to_sarif", "_finding_to_result", "_stable_fingerprint",
                "_result_rule_id", "_get_rule_id", "_custom_rule_name", "_severity_to_level",
                "_generate_locations", "_generate_related_locations", "_generate_code_flows",
            )),
        )

    def _iter_cached_sarif(self, report: Report) -> Iterator[str]:
        from bundleInspector.reporter.prepared_snapshot import renderer_preparation_key
        from bundleInspector.reporter.render_cache import reuse_renderer_output

        revision = self._output_revision()

        def key() -> tuple[object, ...] | None:
            if not self._cacheable_output(report) or self._output_revision() != revision:
                return None
            prepared = renderer_preparation_key(
                report, sanitizer=sanitize_report_copy, renderer="sarif",
                visible_chars=self.secret_visible_chars,
                recordwise_redaction=self.recordwise_redaction,
                projection_options=(self.recordwise_redaction,),
            )
            return (prepared, revision) if prepared is not None else None

        return reuse_renderer_output(report, key, lambda: self._iter_sarif(report))

    def _prepare_report(self, report: Report) -> Report:
        # Prepare an isolated, validated projection without mutating the caller's Report.
        if type(self) is SARIFReporter and type(report) is Report:
            from bundleInspector.reporter.prepared_snapshot import prepare_renderer_report

            report = prepare_renderer_report(
                report, sanitizer=sanitize_report_copy, renderer="sarif",
                visible_chars=self.secret_visible_chars,
                recordwise_redaction=self.recordwise_redaction,
                projection_options=(self.recordwise_redaction,),
            ).report
        else:
            source_context: AbstractContextManager[ReportSourceReader | None]
            if type(self) is SARIFReporter:
                from bundleInspector.reporter.source_session import checked_report_sources

                source_context = checked_report_sources(report)
            else:
                source_context = nullcontext(None)
            with source_context as reader:
                source_options: _SanitizationSources = {"source_reader": reader} if reader is not None else {}
                report = sanitize_report_copy(
                    report, visible_chars=self.secret_visible_chars, honor_existing_mask=False,
                    recordwise_redaction=self.recordwise_redaction,
                    **source_options,
                )
        normalize_report_completeness(report)
        return report

    def _fingerprints(self, report: Report) -> dict[str, str]:
        # Retain the existing last-wins behavior for duplicate finding IDs.
        return {
            finding.id: self._stable_fingerprint(
                finding,
                self._result_rule_id(finding),
            )
            for finding in report.findings
        }

    def _iter_sarif(self, report: Report) -> Iterator[str]:
        """Avoid full artifact/result trees and the final serialized string.

        Report copies, tool rules, notifications, fingerprint/artifact indexes
        and the largest projected result remain resident. No findings are cut.
        """
        report = self._prepare_report(report)
        fingerprints = self._fingerprints(report)
        artifact_indexes = self._build_artifact_index(report)
        run = {
            "tool": self._generate_tool(report),
            "invocations": [self._generate_invocation(report)],
            "artifacts": ProjectedArray(
                range(len(report.assets)),
                lambda index: self._artifact_to_sarif(report.assets[index], index),
            ),
            "results": ProjectedArray(
                report.findings,
                lambda finding: self._finding_to_result(
                    finding, report, fingerprints, artifact_indexes,
                ),
            ),
            "taxonomies": self._generate_taxonomies(),
            **self._target_properties(report),
        }
        sarif = {
            "$schema": self.SARIF_SCHEMA,
            "version": self.SARIF_VERSION,
            "runs": [run],
        }
        return iter_json_chunks(sarif, indent=2, ensure_ascii=False)

    def _generate_run(
        self,
        report: Report,
        fingerprints: dict[str, str] | None = None,
    ) -> dict[str, Any]:
        """Generate a SARIF run object."""
        return {
            "tool": self._generate_tool(report),
            "invocations": [self._generate_invocation(report)],
            "artifacts": self._generate_artifacts(report),
            "results": self._generate_results(report, fingerprints or {}),
            "taxonomies": self._generate_taxonomies(),
            **self._target_properties(report),
        }

    @staticmethod
    def _target_properties(report: Report) -> dict[str, Any]:
        properties: dict[str, Any] = {}
        if report.targets:
            properties["targets"] = [
                target.model_dump(include={"id", "label", "origin"}) for target in report.targets
            ]
        if report.server_info is not None:
            from bundleInspector.core.server_info.summary import sarif_server_info

            properties["bundleInspector"] = {"serverInfo": sarif_server_info(report.server_info)}
        return {"properties": properties} if properties else {}

    def _generate_tool(self, report: Report | None = None) -> dict[str, Any]:
        """Generate tool information."""
        return {
            "driver": {
                "name": self.TOOL_NAME,
                "fullName": self.TOOL_FULL_NAME,
                "version": __version__,
                "informationUri": self.TOOL_INFO_URI,
                "rules": self._generate_rules(report),
            }
        }

    def _generate_rules(self, report: _FindingsSource | None = None) -> list[dict[str, Any]]:
        """Generate rule definitions."""
        rules = [
            {
                "id": "JSFINDER001",
                "name": "HardcodedSecret",
                "shortDescription": {"text": "Credential candidate detected"},
                "fullDescription": {
                    "text": "A value resembles a credential or occurs in credential-related syntax. Validity, privilege and exploitability require verification."
                },
                "helpUri": f"{self.TOOL_INFO_URI}/docs/rules/secrets",
                "defaultConfiguration": {"level": "error"},
                "properties": {"category": "Security", "tags": ["secret", "credential"]},
            },
            {
                "id": "JSFINDER002",
                "name": "InternalEndpoint",
                "shortDescription": {"text": "Endpoint or request evidence"},
                "fullDescription": {
                    "text": "A location clue or request site was identified. Each result's meaning describes its evidence basis; server availability and security impact are not established."
                },
                "helpUri": f"{self.TOOL_INFO_URI}/docs/rules/endpoints",
                "defaultConfiguration": {"level": "warning"},
                "properties": {"category": "Security", "tags": ["endpoint", "api"]},
            },
            {
                "id": "JSFINDER003",
                "name": "InternalDomain",
                "shortDescription": {"text": "Internal domain reference"},
                "fullDescription": {
                    "text": "A reference to an internal or staging domain was detected."
                },
                "helpUri": f"{self.TOOL_INFO_URI}/docs/rules/domains",
                "defaultConfiguration": {"level": "warning"},
                "properties": {"category": "Security", "tags": ["domain", "infrastructure"]},
            },
            {
                "id": "JSFINDER004",
                "name": "FeatureFlag",
                "shortDescription": {"text": "Feature flag detected"},
                "fullDescription": {
                    "text": "A feature flag or configuration toggle was detected."
                },
                "helpUri": f"{self.TOOL_INFO_URI}/docs/rules/flags",
                "defaultConfiguration": {"level": "note"},
                "properties": {"category": "Information", "tags": ["feature-flag", "config"]},
            },
            {
                "id": "JSFINDER005",
                "name": "DebugCode",
                "shortDescription": {"text": "Debug code detected"},
                "fullDescription": {
                    "text": "Debug code such as console.log or debugger statements was detected."
                },
                "helpUri": f"{self.TOOL_INFO_URI}/docs/rules/debug",
                "defaultConfiguration": {"level": "note"},
                "properties": {"category": "Information", "tags": ["debug", "logging"]},
            },
            {
                "id": "JSFINDER006",
                "name": "DomXssSink",
                "shortDescription": {"text": "DOM-XSS / code-injection sink"},
                "fullDescription": {
                    "text": "A DOM, navigation or code-execution sink, or a static flow into it, was identified. "
                            "Attacker control, runtime reachability and exploitability require verification."
                },
                "helpUri": f"{self.TOOL_INFO_URI}/docs/rules/sinks",
                "defaultConfiguration": {"level": "error"},
                "properties": {"category": "Security", "tags": ["sink", "xss", "CWE-79"]},
            },
            {
                "id": "JSFINDER007",
                "name": "InsecureFileUpload",
                "shortDescription": {"text": "Client-side file-upload surface"},
                "fullDescription": {
                    "text": "A client-side upload surface or validation check was identified. "
                            "This does not establish that server-side validation is absent or bypassable."
                },
                "helpUri": f"{self.TOOL_INFO_URI}/docs/rules/uploads",
                "defaultConfiguration": {"level": "warning"},
                "properties": {"category": "Security", "tags": ["upload", "file-upload", "CWE-434"]},
            },
            {
                "id": "JSFINDER008",
                "name": "PublicClientConfiguration",
                "shortDescription": {"text": "Public client configuration identified"},
                "fullDescription": {
                    "text": (
                        "An intentionally client-visible provider identifier or configuration value "
                        "was identified. It is not an authenticator by itself; verify ownership, "
                        "provider restrictions, allowed origins, and abuse controls."
                    )
                },
                "helpUri": f"{self.TOOL_INFO_URI}/docs/rules/public-configuration",
                "defaultConfiguration": {"level": "note"},
                "properties": {
                    "category": "Information",
                    "tags": ["configuration", "public-identifier"],
                },
            },
            {
                "id": "JSFINDER009",
                "name": "ClientRouteInventory",
                "shortDescription": {"text": "Client-side route inventory identified"},
                "fullDescription": {
                    "text": (
                        "A client-side route declaration or inferred route was identified. "
                        "This is navigation inventory and does not by itself prove that an HTTP "
                        "request is issued or that the route is reachable."
                    )
                },
                "helpUri": f"{self.TOOL_INFO_URI}/docs/rules/routes",
                "defaultConfiguration": {"level": "note"},
                "properties": {
                    "category": "Information",
                    "tags": ["route", "client-inventory"],
                },
            },
        ]
        defined = {rule["id"] for rule in rules}
        for finding in report.findings if report is not None else []:
            rule_id = self._result_rule_id(finding)
            if rule_id in defined:
                continue
            rules.append({
                "id": rule_id,
                "name": self._custom_rule_name(finding.rule_id),
                "shortDescription": {"text": finding.title or finding.rule_id},
                "fullDescription": {
                    "text": finding.description or f"Finding emitted by rule {finding.rule_id}."
                },
                "defaultConfiguration": {"level": self._severity_to_level(finding.severity)},
                "properties": {
                    "category": finding.category.value,
                    "tags": ["custom-rule", finding.category.value],
                    "sourceRuleId": finding.rule_id,
                },
            })
            defined.add(rule_id)
        return rules

    @staticmethod
    def _custom_rule_name(rule_id: str) -> str:
        parts = re.split(r"[^A-Za-z0-9]+", rule_id)
        return "".join(part[:1].upper() + part[1:] for part in parts if part) or "CustomRule"

    @staticmethod
    def _stable_fingerprint(finding: Any, rule_id: str) -> str:
        """Deterministic per-finding fingerprint from stable content (DQ-O16).

        The definition is shared with the multi-target report merge (`core.finding_identity`).
        """
        return stable_finding_fingerprint(finding, rule_id)

    def _generate_invocation(self, report: Report) -> dict[str, Any]:
        """Generate invocation information."""
        errors = [str(e) for e in (getattr(report, "errors", None) or [])]
        warnings = [str(w) for w in (getattr(report, "warnings", None) or [])]
        # DQ-O16: reflect REAL completeness (not unconditionally True) and surface report
        # errors/warnings as execution notifications instead of an empty list.
        completeness = getattr(report, "completeness", None)
        completeness_issues = list(getattr(completeness, "issues", None) or [])
        invocation: dict[str, Any] = {
            "executionSuccessful": not errors and bool(
                getattr(completeness, "is_complete", True)
            ),
            "toolExecutionNotifications": [
                {"level": "error", "message": {"text": e}} for e in errors
            ] + [
                {"level": "warning", "message": {"text": w}} for w in warnings
            ] + [
                {
                    "level": "warning" if issue.retryable else "error",
                    "message": {
                        "text": f"[{issue.stage}:{issue.code}] {issue.message}",
                    },
                    "properties": {"details": issue.details},
                }
                for issue in completeness_issues
            ],
        }
        if report.created_at:
            invocation["startTimeUtc"] = report.created_at.isoformat()
        if report.completed_at:
            invocation["endTimeUtc"] = report.completed_at.isoformat()
        return invocation

    def _generate_artifacts(self, report: Report) -> list[dict[str, Any]]:
        """Generate artifacts (analyzed files)."""
        return [self._artifact_to_sarif(asset, index) for index, asset in enumerate(report.assets)]

    @staticmethod
    def _artifact_to_sarif(asset: JSAsset, index: int) -> dict[str, Any]:
        return {
            "location": {"uri": asset.url, "index": index},
            "length": asset.size,
            "mimeType": "application/javascript",
            "hashes": {"sha-256": asset.content_hash},
        }

    @staticmethod
    def _build_artifact_index(
        report: Report,
    ) -> dict[tuple[str, str], int | None]:
        """Map one exact asset version to its unique SARIF artifact index."""
        indexes: dict[tuple[str, str], int | None] = {}
        for index, asset in enumerate(report.assets):
            key = (asset.url, asset.content_hash)
            indexes[key] = index if key not in indexes else None
        return indexes

    def _generate_results(
        self,
        report: Report,
        fingerprints: dict[str, str] | None = None,
    ) -> list[dict[str, Any]]:
        """Generate results (findings)."""
        results = []
        artifact_indexes = self._build_artifact_index(report)

        for finding in report.findings:
            result = self._finding_to_result(
                finding,
                report,
                fingerprints or {},
                artifact_indexes,
            )
            results.append(result)

        return results

    def _finding_to_result(
        self,
        finding: Finding,
        report: Report,
        fingerprints: _FingerprintLookup | None = None,
        artifact_indexes: _ArtifactLookup | None = None,
    ) -> dict[str, Any]:
        """Convert a Finding to a SARIF result."""
        # Map finding type to rule ID
        rule_id = self._result_rule_id(finding)

        # Reconnaissance and security candidates do not establish a violated
        # security property. SARIF 2.1.0 3.27.9/10 requires level=none for these
        # kinds; retain our independent triage severity in properties.
        effective_severity = finding_effective_severity(finding)
        level = self._severity_to_level(Severity(effective_severity))
        meaning = finding.meaning
        kind = "fail"
        if rule_id.startswith("JSFINDER") or finding.rule_id == "chunk-analyzer":
            kind = "review" if meaning.security_impact == "unverified" else "informational"
            level = "none"

        # Build the result
        result = {
            "ruleId": rule_id,
            "kind": kind,
            "level": level,
            "message": {
                "text": finding.title,
            },
            "locations": self._generate_locations(finding, report, artifact_indexes),
            "fingerprints": {
                # DQ-O16: derive from STABLE content, not the per-run uuid finding.id, so SARIF
                # baselining/dedup is deterministic across runs.
                "primaryLocationLineHash": (fingerprints or {}).get(
                    finding.id,
                    self._stable_fingerprint(finding, rule_id),
                ),
            },
            "properties": {
                "confidence": finding.confidence.value if finding.confidence else "medium",
                "riskTier": finding_effective_risk_tier(finding) or "P3",
                "riskScore": finding_effective_risk_score(finding),
                "rawSeverity": finding.severity.value,
                "effectiveSeverity": effective_severity,
                "rawRiskTier": finding.risk_tier.value if finding.risk_tier else None,
                "rawRiskScore": finding.risk_score,
                "category": finding.category.value if finding.category else "unknown",
                "valueType": finding.value_type,
                **({"targetIds": finding.target_ids} if finding.target_ids else {}),
                "meaning": meaning.model_dump(mode="json"),
            },
        }

        related_locations = self._generate_related_locations(
            finding,
            report,
            artifact_indexes,
        )
        if related_locations:
            result["relatedLocations"] = related_locations

        generate_flows = self._generate_code_flows
        if (
            "flow_locations" in finding.metadata
            and getattr(generate_flows, "__func__", None) is SARIFReporter._generate_code_flows
        ):
            indexes = artifact_indexes if artifact_indexes is not None else self._build_artifact_index(report)
            code_flows = generate_flows(finding, indexes)
        else:
            # Existing reporter overrides accept a finding as their only argument.
            code_flows = generate_flows(finding)
        if code_flows:
            result["codeFlows"] = code_flows

        return result

    def _generate_locations(
        self,
        finding: Finding,
        report: Report,
        artifact_indexes: _ArtifactLookup | None = None,
    ) -> list[dict[str, Any]]:
        """Generate location information for a finding."""
        locations: list[dict[str, Any]] = []

        if not finding.evidence:
            return locations

        indexes = (
            artifact_indexes
            if artifact_indexes is not None
            else self._build_artifact_index(report)
        )
        artifact_index = indexes.get(
            (finding.evidence.file_url, finding.evidence.file_hash)
        )

        location_uri = finding.evidence.original_file_url or finding.evidence.file_url
        start_line = (
            finding.evidence.original_line
            if finding.evidence.original_line is not None and finding.evidence.original_line > 0
            else finding.evidence.line if finding.evidence.line > 0
            else 1
        )
        original_column = finding.evidence.original_column
        start_column = ((original_column if original_column is not None else finding.evidence.column or 0) + 1)
        snippet_text = finding.metadata.get("original_snippet") or finding.evidence.snippet

        location: dict[str, Any] = {
            "physicalLocation": {
                "artifactLocation": {
                    "uri": location_uri,
                },
                "region": {
                    "startLine": start_line,
                    "startColumn": start_column,
                },
            },
            "message": {
                "text": finding.description or finding.title,
            },
        }

        if artifact_index is not None and location_uri == finding.evidence.file_url:
            location["physicalLocation"]["artifactLocation"]["index"] = artifact_index

        # Add snippet if available
        if snippet_text:
            location["physicalLocation"]["region"]["snippet"] = {
                "text": snippet_text,
            }

        locations.append(location)

        return locations

    def _generate_code_flows(
        self, finding: Finding, artifact_indexes: _ArtifactLookup | None = None,
    ) -> list[dict[str, Any]]:
        """Project recorded source/sink anchors, never arbitrary snippet lines.

        Flow coordinates belong to the analyzed bundle. A source map for the
        finding's sink alone cannot relocate its source or intermediate steps.
        """
        if finding.value_type != "taint_flow" or not finding.evidence:
            return []
        metadata = finding.metadata
        source_line, sink_line = metadata.get("source_line"), metadata.get("sink_line")
        if (
            metadata.get("proof_scope") != "static_dataflow"
            or any(not _valid_coordinate(line, minimum=1) for line in (source_line, sink_line))
        ):
            return []
        positions = []
        if "flow_locations" in metadata:
            anchors = metadata["flow_locations"]
            if type(anchors) is not dict or artifact_indexes is None:
                return []
            for role, expected_line in (("source", source_line), ("sink", sink_line)):
                anchor = anchors.get(role)
                if type(anchor) is not dict or anchor.get("line") != expected_line:
                    return []
                if role == "sink" and not _matches_recorded_sink(finding, anchor):
                    return []
                position = _recorded_flow_position(anchor, artifact_indexes)
                if position is None:
                    return []
                positions.append(position)
        else:
            if sink_line != finding.evidence.line:
                return []
            positions = [
                {"artifactLocation": {"uri": finding.evidence.file_url}, "region": {"startLine": line}}
                for line in (source_line, sink_line)
            ]
            # Older flows record the input line in analyzed coordinates. Only the primary
            # evidence carries the sink's source-map location.
            evidence = finding.evidence
            if (
                evidence.original_file_url
                and _valid_coordinate(evidence.original_line, minimum=1)
                and _valid_coordinate(evidence.original_column, minimum=0)
                and evidence.original_column < (1 << 53) - 1
            ):
                positions[1] = {
                    "artifactLocation": {"uri": evidence.original_file_url},
                    "region": {"startLine": evidence.original_line, "startColumn": evidence.original_column + 1},
                }
        thread_flow_locations = []
        for label, position in zip(("Static input source", "Static sink"), positions, strict=True):
            thread_flow_locations.append({
                "location": {
                    "physicalLocation": position,
                    "message": {"text": label},
                },
            })
        return [{
            "message": {"text": "Static source-to-sink summary; intermediate steps and runtime execution are not established."},
            "properties": {
                "proofScope": "static_dataflow",
                "execution": "unverified",
                "approximate": metadata.get("confirmed") is not True,
            },
            "threadFlows": [{
                "locations": thread_flow_locations,
            }],
        }]

    def _generate_related_locations(
        self,
        finding: Finding,
        report: Report,
        artifact_indexes: _ArtifactLookup | None = None,
    ) -> list[dict[str, Any]]:
        """Generate related locations for normalized bundle positions when source maps exist."""
        if not finding.evidence:
            return []
        if not (finding.evidence.original_file_url or finding.evidence.original_line):
            return []

        indexes = (
            artifact_indexes
            if artifact_indexes is not None
            else self._build_artifact_index(report)
        )
        artifact_index = indexes.get(
            (finding.evidence.file_url, finding.evidence.file_hash)
        )

        related: dict[str, Any] = {
            "id": 1,
            "physicalLocation": {
                "artifactLocation": {
                    "uri": finding.evidence.file_url,
                },
                "region": {
                    "startLine": finding.evidence.line or 1,
                    "startColumn": (finding.evidence.column or 0) + 1,
                },
            },
            "message": {
                "text": "Normalized bundle location",
            },
        }
        if artifact_index is not None:
            related["physicalLocation"]["artifactLocation"]["index"] = artifact_index
        if finding.evidence.snippet:
            related["physicalLocation"]["region"]["snippet"] = {
                "text": finding.evidence.snippet,
            }
        return [related]

    def _generate_taxonomies(self) -> list[dict[str, Any]]:
        """Generate taxonomies (CWE mappings)."""
        return [{
            "name": "CWE",
            "version": "4.9",
            "informationUri": "https://cwe.mitre.org/",
            "taxa": [
                {
                    "id": "CWE-798",
                    "name": "Use of Hard-coded Credentials",
                    "shortDescription": {"text": "Hard-coded credentials in source code"},
                },
                {
                    "id": "CWE-200",
                    "name": "Exposure of Sensitive Information",
                    "shortDescription": {"text": "Information exposure through various means"},
                },
                {
                    "id": "CWE-489",
                    "name": "Active Debug Code",
                    "shortDescription": {"text": "Debug code left in production"},
                },
            ],
        }]

    def _get_rule_id(self, finding: Finding) -> str:
        """Map finding category to rule ID."""
        if is_route_inventory_finding(finding):
            return "JSFINDER009"
        category_map = {
            Category.SECRET: "JSFINDER001",
            Category.ENDPOINT: "JSFINDER002",
            Category.DOMAIN: "JSFINDER003",
            Category.FLAG: "JSFINDER004",
            Category.DEBUG: "JSFINDER005",
            Category.SINK: "JSFINDER006",
            Category.UPLOAD: "JSFINDER007",
            Category.CONFIG: "JSFINDER008",
        }

        return category_map.get(finding.category, "JSFINDER002")

    def _result_rule_id(self, finding: Finding) -> str:
        """Preserve built-ins while giving custom rules a distinct, stable SARIF identity."""
        if is_route_inventory_finding(finding):
            return "JSFINDER009"
        builtin_ids = {
            "secret-detector", "endpoint-detector", "domain-detector", "flag-detector",
            "debug-detector", "sink-detector", "taint", "upload-detector",
            "public-config-detector", "runtime_observed_endpoint", "taint-flow-detector",
        }
        if finding.rule_id in builtin_ids:
            return self._get_rule_id(finding)
        normalized = re.sub(r"[^A-Z0-9._-]+", "-", finding.rule_id.upper()).strip("-._")
        return f"BUNDLEINSPECTOR-{normalized or 'CUSTOM'}"

    def _severity_to_level(self, severity: Severity) -> str:
        """Map BundleInspector severity to SARIF level."""
        severity_map = {
            Severity.CRITICAL: "error",
            Severity.HIGH: "error",
            Severity.MEDIUM: "warning",
            Severity.LOW: "note",
            Severity.INFO: "note",
        }

        return severity_map.get(severity, "warning")


_NATIVE_FULL_RUN_HOOKS = tuple(
    (name, getattr(SARIFReporter, name))
    for name in ("_generate_run", "_generate_artifacts", "_generate_results", "_target_properties")
)
