"""Aggregate explicitly attributed records in a saved report."""

from __future__ import annotations

from collections.abc import Callable, Mapping
from typing import Any

from bundleInspector.core.completeness_semantics import COVERAGE_LOSS, coverage_class
from bundleInspector.core.triage import finding_is_noise
from bundleInspector.storage.models import Category, Finding, JSAsset, Report

UNATTRIBUTED = "__unattributed__"
Scope = tuple[str, str]


def _empty() -> dict[str, Any]:
    return {
        "findings_total": 0,
        "findings_by_severity": {},
        "findings_by_category": {},
        "findings_by_tier": {},
        "effective_candidates": 0,
        "confirmed": 0,
        "demoted": 0,
        "endpoints_unique": 0,
        "secrets_groups": 0,
        "shared_findings": 0,
        "assets_total": 0,
        "assets_first_party": 0,
        "assets_third_party": 0,
        "coverage_status": "complete",
        "coverage_issue_codes": [],
    }


class TargetRollups:
    """Consume each record once. A shared record contributes once to its group."""

    def __init__(
        self, report: Report, admit_unique: Callable[[Scope, str, str], bool] | None = None
    ):
        self.targets = {target.id: target for target in report.targets}
        self.groups = {tid: t.group for tid, t in self.targets.items() if t.group}
        self.rows: dict[Scope, dict[str, Any]] = {("target", tid): _empty() for tid in self.targets}
        self.rows.update({("group", group): _empty() for group in self.groups.values() if group})
        self.coverage: dict[str, list[int]] = {tid: [] for tid in (*self.targets, UNATTRIBUTED)}
        self._seen: set[tuple[Scope, str, str]] = set()
        self.admit_unique = admit_unique or self._admit_unique
        for tid, target in self.targets.items():
            if target.status != "complete":
                for scope in self._scopes([tid]):
                    self.rows[scope]["coverage_status"] = "partial"
        for index, issue in enumerate(report.completeness.issues):
            ids = issue.details.get("target_ids", [])
            tids = self.members(
                [issue.details.get("target_id"), *(ids if isinstance(ids, list) else [])]
            )
            for tid in tids:
                self.coverage[tid].append(index)
            for scope in self._scopes(tids):
                row = self.rows[scope]
                if coverage_class(issue) == COVERAGE_LOSS:
                    row["coverage_status"] = "partial"
                codes = row["coverage_issue_codes"]
                if len(codes) < 32 and issue.code not in codes:
                    codes.append(issue.code)

    def _admit_unique(self, scope: Scope, metric: str, identity: str) -> bool:
        key = (scope, metric, identity)
        if key in self._seen:
            return False
        self._seen.add(key)
        return True

    def members(self, ids: list[Any]) -> list[str]:
        tids = sorted({tid for tid in ids if isinstance(tid, str) and tid in self.targets})
        if tids:
            return tids
        if ("target", UNATTRIBUTED) not in self.rows:
            self.rows["target", UNATTRIBUTED] = _empty()
        return [UNATTRIBUTED]

    def _scopes(self, tids: list[str]) -> list[Scope]:
        groups = sorted({self.groups[tid] for tid in tids if tid in self.groups})
        return [
            *(("target", tid) for tid in tids),
            *(("group", group) for group in groups if group),
        ]

    def finding(self, finding: Finding, group_id: str | None = None) -> list[str]:
        tids = self.members(finding.target_ids)
        state = (
            "demoted"
            if finding_is_noise(finding)
            else "confirmed"
            if finding.metadata.get("confirmed") is True
            else "effective_candidates"
        )
        category = finding.category
        metric = {Category.ENDPOINT: "endpoints_unique", Category.SECRET: "secrets_groups"}.get(
            category
        )
        identity = group_id
        if metric and identity is None:
            identity = f"{finding.value_type}/{finding.value_hash}"
        for scope in self._scopes(tids):
            row = self.rows[scope]
            row["findings_total"] += 1
            row[state] += 1
            row["shared_findings"] += int(len(tids) > 1)
            for axis, value in (
                ("severity", finding.severity),
                ("category", category),
                ("tier", finding.risk_tier),
            ):
                if value is not None:
                    counts = row["findings_by_" + axis]
                    counts[value.value] = counts.get(value.value, 0) + 1
            if metric and identity is not None and self.admit_unique(scope, metric, identity):
                row[metric] += 1
        return tids

    def asset(self, asset: JSAsset) -> None:
        tids = self.members(asset.target_ids)
        first = set(tids).intersection(asset.first_party_target_ids)
        first_scopes = set(self._scopes(sorted(first)))
        if tids == [UNATTRIBUTED] and asset.is_first_party:
            first_scopes.add(("target", UNATTRIBUTED))
        for scope in self._scopes(tids):
            row = self.rows[scope]
            row["assets_total"] += 1
            row["assets_first_party" if scope in first_scopes else "assets_third_party"] += 1

    def result(self) -> dict[str, Any]:
        return {
            "targets": {tid: self.rows["target", tid] for tid in self.targets},
            "groups": {group: row for (axis, group), row in self.rows.items() if axis == "group"},
            "unattributed": self.rows.get(("target", UNATTRIBUTED)),
        }

    def dashboard_fields(self) -> dict[str, Any]:
        result = self.result()
        targets = result["targets"]
        if result["unattributed"] is not None:
            targets[UNATTRIBUTED] = result["unattributed"]
        return {
            "targets": [
                target.model_dump(mode="json", exclude_none=True)
                for target in self.targets.values()
            ],
            "rollups_by_target": targets,
            "rollups_by_group": result["groups"],
            "coverage_by_target": self.coverage,
        }


def target_rollups(report: Report) -> dict[str, Any]:
    from bundleInspector.reporter.prepared_snapshot import secret_group_refs

    summary = TargetRollups(report)
    group_refs = secret_group_refs(report)
    for index, finding in enumerate(report.findings):
        summary.finding(finding, group_refs.get(index))
    for asset in report.assets:
        summary.asset(asset)
    return summary.result()


def dashboard_target_fields(
    report: Report,
    group_refs: Mapping[int, dict[str, Any]],
    facets: dict[str, Any],
) -> dict[str, Any]:
    summary = TargetRollups(report)
    index: dict[str, list[int]] = {tid: [] for tid in summary.coverage}
    for ordinal, finding in enumerate(report.findings):
        for tid in summary.finding(finding, group_refs[ordinal]["group_id"]):
            index[tid].append(ordinal)
    for asset in report.assets:
        summary.asset(asset)
    facets["target"] = index
    return summary.dashboard_fields()
