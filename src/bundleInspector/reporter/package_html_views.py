"""Native dashboard sections built from authenticated, sanitized record streams.

The disposable index owns report-sized grouping and presentation state. Native
helpers see at most one record, preserving their field and derivation semantics;
the returned containers replay indexed rows, including nested facet arrays.
"""

from __future__ import annotations

from collections.abc import Callable, Iterator, Mapping
from functools import partial
from types import SimpleNamespace
from typing import Any

from bundleInspector.core.targets import UNATTRIBUTED, Scope, TargetRollups
from bundleInspector.reporter import dashboard_viewmodel as native
from bundleInspector.reporter.package_html_index import HTMLIndex, dump, key, load
from bundleInspector.reporter.redaction import is_canonical_redaction_mask
from bundleInspector.storage.models import Category, Report

_FACET_NAMES = (
    "severity", "confidence", "tier", "risk_tier", "category", "value_type", "party",
    "status", "review_state", "tag", "first_party", "confirmed", "static_runtime",
    "sensitive_hidden",
)


def _execute(index: HTMLIndex, sql: str, parameters: tuple = ()) -> None:
    index.execute(sql, parameters).close()


def _schema(index: HTMLIndex) -> None:
    for statement in (
        "CREATE TABLE html_groups (ordinal INTEGER PRIMARY KEY, id TEXT NOT NULL, "
        "kind TEXT NOT NULL, category TEXT NOT NULL, value_type BLOB NOT NULL, "
        "display_value BLOB NOT NULL, occurrences INTEGER NOT NULL)",
        "CREATE TABLE html_group_keys (kind TEXT NOT NULL, first BLOB NOT NULL, "
        "second BLOB NOT NULL, third BLOB NOT NULL, group_ordinal INTEGER NOT NULL, "
        "PRIMARY KEY(kind,first,second,third)) WITHOUT ROWID",
        "CREATE TABLE html_finding_groups (ordinal INTEGER PRIMARY KEY, group_ordinal INTEGER NOT NULL)",
        "CREATE TABLE html_facet_keys (axis TEXT NOT NULL, value BLOB NOT NULL, "
        "ordinal INTEGER NOT NULL, PRIMARY KEY(axis,value)) WITHOUT ROWID",
        "CREATE INDEX html_facet_order ON html_facet_keys(axis,ordinal)",
        "CREATE TABLE html_facet_members (axis TEXT NOT NULL, value BLOB NOT NULL, "
        "ordinal INTEGER NOT NULL, member INTEGER NOT NULL, "
        "PRIMARY KEY(axis,value,ordinal)) WITHOUT ROWID",
        "CREATE TABLE html_view_rows (section TEXT NOT NULL, ordinal INTEGER NOT NULL, "
        "subordinal INTEGER NOT NULL, payload BLOB NOT NULL, "
        "PRIMARY KEY(section,ordinal,subordinal)) WITHOUT ROWID",
    ):
        _execute(index, statement)


def _records(records: Callable[[str], Iterator[Any]], kind: str) -> Iterator[Any]:
    iterator = iter(records(kind))
    try:
        yield from iterator
    finally:
        close = getattr(iterator, "close", None)
        if close is not None:
            close()


def _groups(
    index: HTMLIndex, records: Callable[[str], Iterator[Any]],
    secret_group_refs: Mapping[int, str] | None = None,
) -> dict[str, int]:
    next_secret = next_public = next_occurrence = next_group = 1
    summary = {
        "raw_occurrences": 0, "confirmed_occurrences": 0,
        "effective_candidate_occurrences": 0, "demoted_occurrences": 0,
        "candidate_occurrences": 0, "unique_public_values": 0,
        "secret_value_groups": 0, "review_needed_occurrences": 0,
        "group_occurrence_total": 0,
    }
    review_names = {
        "confirmed_signal": "confirmed_occurrences", "likely_noise": "demoted_occurrences",
        "needs_review": "effective_candidate_occurrences",
    }
    if secret_group_refs is not None:
        _execute(index, "CREATE TABLE html_supplied_secret_ids (id TEXT PRIMARY KEY) WITHOUT ROWID")
        for reference in secret_group_refs.values():
            if native._valid_secret_group_id(reference):
                _execute(index, "INSERT OR IGNORE INTO html_supplied_secret_ids VALUES (?)", (reference,))
    for ordinal, finding in enumerate(_records(records, "findings")):
        category = native._enum_value(finding.category, "unknown")
        value_type = finding.value_type or ""
        display_value = None
        lookup = None
        supplied = None
        if finding.category == Category.SECRET:
            kind = "secret_value"
            raw = finding.extracted_value
            if secret_group_refs is not None:
                candidate = secret_group_refs.get(ordinal)
                if native._valid_secret_group_id(candidate):
                    supplied = candidate
                    lookup = (kind, key(candidate), b"", b"")
            elif (
                type(raw) is str and raw != ""
                and not is_canonical_redaction_mask(raw)
            ):
                lookup = (kind, key(finding.value_type or finding.rule_id), key(raw), b"")
        elif finding.category in {Category.ENDPOINT, Category.FLAG}:
            kind = "public_value"
            display_value = finding.extracted_value
            lookup = (kind, key(category), key(value_type), key(display_value))
        else:
            kind = "occurrence"
        row = (
            index.one(
                "SELECT group_ordinal FROM html_group_keys "
                "WHERE kind=? AND first=? AND second=? AND third=?", lookup,
            ) if lookup is not None else None
        )
        if row is None:
            group_ordinal = next_group - 1
            next_group += 1
            if kind == "secret_value":
                if supplied is not None:
                    group_id = supplied
                else:
                    while True:
                        group_id = f"sv-{next_secret:06d}"
                        next_secret += 1
                        if secret_group_refs is None:
                            break
                        if index.one("SELECT id FROM html_supplied_secret_ids WHERE id=?", (group_id,)) is None:
                            _execute(index, "INSERT INTO html_supplied_secret_ids VALUES (?)", (group_id,))
                            break
                summary["secret_value_groups"] += 1
            elif kind == "public_value":
                group_id = f"pv-{next_public:06d}"
                next_public += 1
                summary["unique_public_values"] += 1
            else:
                group_id = f"oc-{next_occurrence:06d}"
                next_occurrence += 1
            _execute(index, "INSERT INTO html_groups VALUES (?,?,?,?,?,?,1)", (
                group_ordinal, group_id, kind, category, dump(value_type), dump(display_value),
            ))
            if lookup is not None:
                _execute(index, "INSERT INTO html_group_keys VALUES (?,?,?,?,?)", (*lookup, group_ordinal))
        else:
            group_ordinal = row[0]
            _execute(index, "UPDATE html_groups SET occurrences=occurrences+1 WHERE ordinal=?", (group_ordinal,))
        _execute(index, "INSERT INTO html_finding_groups VALUES (?,?)", (ordinal, group_ordinal))
        summary["raw_occurrences"] += 1
        summary[review_names[native._review_state(finding)]] += 1
    summary["candidate_occurrences"] = summary["raw_occurrences"]
    summary["review_needed_occurrences"] = summary["effective_candidate_occurrences"]
    summary["group_occurrence_total"] = summary["raw_occurrences"]
    return summary


def _group_ref(index: HTMLIndex, ordinal: int) -> dict[str, Any]:
    row = index.one(
        "SELECT g.id,g.kind,g.occurrences FROM html_finding_groups f "
        "JOIN html_groups g ON g.ordinal=f.group_ordinal WHERE f.ordinal=?", (ordinal,),
    )
    if row is None:
        raise ValueError("stored dashboard finding group is unavailable")
    return {"group_id": row[0], "group_kind": row[1], "group_occurrence_count": row[2]}


def _store_tree(index: HTMLIndex, section: str, ordinal: int, tree: Any) -> None:
    if isinstance(tree, dict):
        for name, value in tree.items():
            _store_tree(index, f"{section}/{name}", ordinal, value)
        return
    for subordinal, entry in enumerate(tree):
        if isinstance(entry, dict) and "finding_index" in entry:
            entry["finding_index"] = ordinal
        _execute(index, "INSERT INTO html_view_rows VALUES (?,?,?,?)", (
            section, ordinal, subordinal, dump(entry),
        ))


def _tree_view(index: HTMLIndex, section: str, empty_tree: Any) -> Any:
    if isinstance(empty_tree, dict):
        return {
            name: _tree_view(index, f"{section}/{name}", value)
            for name, value in empty_tree.items()
        }
    return index.array(
        "SELECT payload FROM html_view_rows WHERE section=? ORDER BY ordinal,subordinal",
        (section,), project=lambda row: load(row[0]),
    )


def _store_facets(index: HTMLIndex, facets: dict[str, dict], ordinal: int, sequence: int) -> int:
    for axis, values in facets.items():
        for value, members in values.items():
            encoded = key(value)
            _execute(index, "INSERT OR IGNORE INTO html_facet_keys VALUES (?,?,?)", (axis, encoded, sequence))
            for _ in members:
                _execute(index, "INSERT INTO html_facet_members VALUES (?,?,?,?)", (
                    axis, encoded, sequence, ordinal,
                ))
                sequence += 1
    return sequence


def _facet_views(index: HTMLIndex, *, include_targets: bool = False) -> dict[str, Mapping[str, Any]]:
    result: dict[str, Mapping[str, Any]] = {}
    for axis in (*_FACET_NAMES, "target") if include_targets else _FACET_NAMES:
        def project(row: tuple, axis: str = axis) -> tuple[str, list]:
            encoded = row[0]
            return encoded.decode("utf-8", "surrogatepass"), index.array(
                "SELECT member FROM html_facet_members WHERE axis=? AND value=? ORDER BY ordinal",
                (axis, encoded), project=lambda member: member[0],
            )
        result[axis] = index.mapping(
            "SELECT value FROM html_facet_keys WHERE axis=? ORDER BY ordinal", (axis,), project=project,
        )
    return result


def _group_views(index: HTMLIndex) -> dict[str, list]:
    result: dict[str, list] = {}
    for name, column, decode in (
        ("group_ids", "id", False), ("group_kinds", "kind", False),
        ("categories", "category", False), ("value_types", "value_type", True),
        ("display_values", "display_value", True), ("occurrence_counts", "occurrences", False),
    ):
        result[name] = index.array(
            f"SELECT {column} FROM html_groups ORDER BY ordinal",
            project=(lambda row: load(row[0])) if decode else (lambda row: row[0]),
        )
    result["finding_group_indexes"] = index.array(
        "SELECT group_ordinal FROM html_finding_groups ORDER BY ordinal", project=lambda row: row[0],
    )
    return result


class _CountOnly:
    """Supply native field-name-only access-scope projection with exact counts."""

    def __init__(self, count: int) -> None:
        self._count = count

    def __len__(self) -> int:
        return self._count


def build_views(
    index: HTMLIndex,
    header: Report,
    *,
    records: Callable[[str], Iterator[Any]],
    finding_ref_at: Callable[[int], str | None],
    analysis_ref: str | None,
    counts: dict[str, int],
    default_locale: str = "en",
    secret_group_refs: Mapping[int, str] | None = None,
) -> dict[str, Any]:
    """Build fixed native sections; caller owns the index through every read.

    Header summary/completeness and all-or-none join references must already be
    admitted by the caller. Records must be fresh exact native models from the
    authenticated sanitized package, never live source material.
    """
    _schema(index)
    i18n = native.build_i18n_contract(default_locale)
    occurrences = _groups(index, records, secret_group_refs)
    errors: dict[str, list[dict[str, str]]] = {
        name: [] for name in ("fragments", "catalogs", "secrets", "infrastructure", "access_scope", "search_index", "server_info")
    }
    halted: set[str] = set()
    first_party_sev: dict[str, int] = {}
    demoted_sev: dict[str, int] = {}
    effective_severity = dict.fromkeys(header.summary.findings_by_severity, 0)
    effective_tier = dict.fromkeys(header.summary.findings_by_tier, 0)
    category_counts = dict.fromkeys((category.value for category in Category), 0)
    first_party = demoted = facet_sequence = 0
    targets = None
    if header.targets:
        _execute(index, "CREATE TABLE html_target_unique (scope BLOB, metric TEXT, identity TEXT, "
                 "PRIMARY KEY(scope, metric, identity)) WITHOUT ROWID")

        def admit_unique(scope: Scope, metric: str, identity: str) -> bool:
            cursor = index.execute("INSERT OR IGNORE INTO html_target_unique VALUES (?,?,?)",
                                   (dump(scope), metric, identity))
            try:
                return cursor.rowcount == 1
            finally:
                cursor.close()

        targets = TargetRollups(header, admit_unique)
        for tid in (*targets.targets, UNATTRIBUTED):
            _execute(index, "INSERT INTO html_facet_keys VALUES ('target',?,?)", (key(tid), facet_sequence))
            facet_sequence += 1
    singleton = header.model_copy(deep=False, update={"findings": [], "assets": [], "correlations": [], "clusters": []})
    empty_catalogs = native._build_catalogs(singleton, [])
    empty_secrets = native._build_secret_views(singleton, [], {})
    empty_infrastructure = native._build_infrastructure(singleton, [])

    for ordinal, finding in enumerate(_records(records, "findings")):
        singleton.findings = [finding]
        group_ref = _group_ref(index, ordinal)
        finding_ref = finding_ref_at(ordinal)
        joins = SimpleNamespace(finding_refs=(finding_ref,)) if finding_ref is not None else None
        facets, fragments = native._build_facets_and_fragments(
            singleton, [finding], errors["fragments"], joins, {0: group_ref},
            explanation_catalog=i18n["catalogs"]["en"],
        )
        if targets is not None:
            facets["target"] = {tid: [0] for tid in targets.finding(finding, group_ref["group_id"])}
        facet_sequence = _store_facets(index, facets, ordinal, facet_sequence)
        _execute(index, "INSERT INTO html_view_rows VALUES ('fragments',?,0,?)", (ordinal, dump(fragments["0"])))
        builders: tuple[tuple[str, Callable[[], Any]], ...] = (
            ("catalogs", partial(native._build_catalogs, singleton, errors["catalogs"])),
            ("secrets", partial(native._build_secret_views, singleton, errors["secrets"], {0: group_ref})),
            ("infrastructure", lambda: native._build_infrastructure(singleton, errors["infrastructure"])),
            ("search_index", lambda: native._build_search_index(singleton, errors["search_index"])),
        )
        for section, build in builders:
            if section in halted:
                continue
            tree = build()
            if section == "search_index":
                for entry in tree:
                    entry["index"] = ordinal
            _store_tree(index, section, ordinal, tree)
            if errors[section]:
                halted.add(section)
        severity = native._presentation_severity(finding, None)
        effective_severity[severity] = effective_severity.get(severity, 0) + 1
        tier = native._presentation_risk_tier(finding, None)
        if tier is not None:
            effective_tier[tier] = effective_tier.get(tier, 0) + 1
        noisy = native.is_noise(finding)
        bucket = demoted_sev if noisy else first_party_sev
        bucket[severity] = bucket.get(severity, 0) + 1
        category = getattr(getattr(finding, "category", None), "value", None)
        if category in category_counts:
            category_counts[category] += 1
        if noisy:
            demoted += 1
        else:
            first_party += 1

    singleton.findings = []
    assets_parsed = 0
    for ordinal, asset in enumerate(_records(records, "assets")):
        if targets is not None:
            targets.asset(asset)
        assets_parsed += bool(getattr(asset, "parse_success", False))
        if "search_index" in halted:
            continue
        singleton.assets = [asset]
        entries = native._build_search_index(singleton, errors["search_index"])
        for entry in entries:
            entry["index"] = entry["asset_index"] = ordinal
        _store_tree(index, "search_index", counts["findings"] + ordinal, entries)
        if errors["search_index"]:
            halted.add("search_index")
    singleton.assets = []

    catalogs = _tree_view(index, "catalogs", empty_catalogs)
    category_counts.update({
        "routes": len(catalogs["routes"]),
        "runtime_observed": len(catalogs["access_control"]["runtime"]),
        "dormant": len(catalogs["access_control"]["dormant"]),
        "gated": len(catalogs["access_control"]["gated"]),
        "graphql": len(catalogs["realtime"]["graphql"]),
        "websocket": len(catalogs["realtime"]["websocket_endpoints"]) + len(catalogs["realtime"]["websocket_messages"]),
    })
    severity_split = []
    for severity in native._SEV_NAMES:
        focused_count, noisy_count = first_party_sev.get(severity, 0), demoted_sev.get(severity, 0)
        if focused_count + noisy_count:
            severity_split.append({
                "sev": severity, "demoted": noisy_count, "total": focused_count + noisy_count,
                "first_party": focused_count,
            })
    meta = {
        "report_id": header.id, "job_id": header.job_id,
        "revision": native._analysis_revision(header), "target": native._primary_target(header),
        "completeness_status": getattr(getattr(header.completeness, "status", None), "value", "complete"),
        "created_at": header.created_at.isoformat() if header.created_at else None,
        "completed_at": header.completed_at.isoformat() if header.completed_at else None,
        "duration_seconds": header.duration_seconds, "seed_urls": list(header.seed_urls),
        "total_findings": header.summary.total_findings, "total_js_files": header.summary.total_js_files,
    }
    if analysis_ref is not None:
        meta["ai_analysis_ref"] = analysis_ref
    access_report = SimpleNamespace(**{name: _CountOnly(counts[name]) for name in ("findings", "assets", "correlations", "clusters")})
    access_scope = native._build_access_scope(access_report, errors["access_scope"])
    server_info = native._build_server_info(header, errors["server_info"])
    return {
        "schema": 2 if targets is not None else 1, "i18n": i18n,
        "facets": _facet_views(index, include_targets=targets is not None),
        "fragments": index.mapping(
            "SELECT ordinal,payload FROM html_view_rows WHERE section='fragments' ORDER BY ordinal",
            project=lambda row: (str(row[0]), load(row[1])),
        ),
        "finding_groups": _group_views(index), "occurrences": occurrences,
        "catalogs": catalogs, "secrets": _tree_view(index, "secrets", empty_secrets),
        "infrastructure": _tree_view(index, "infrastructure", empty_infrastructure),
        "search_index": _tree_view(index, "search_index", []),
        "coverage": native._build_coverage(header),
        "correlation_quality": native._build_correlation_quality(header),
        "access_scope": access_scope,
        "derived_errors": [error for section in errors.values() for error in section],
        "meta": meta,
        "rollups": {
            "by_severity": effective_severity, "by_effective_severity": dict(effective_severity),
            "by_raw_severity": dict(header.summary.findings_by_severity),
            "by_category": dict(header.summary.findings_by_category), "by_tier": effective_tier,
            "counts": category_counts, "first_party_vs_demoted": {"first_party": first_party, "demoted": demoted},
            "assets_total": counts["assets"], "assets_parsed": assets_parsed,
            "parse_success_rate": assets_parsed / counts["assets"] if counts["assets"] else None,
            "severity_split": severity_split,
        },
        **(targets.dashboard_fields() if targets is not None else {}),
        **({"server_info": server_info} if server_info is not None else {}),
    }
