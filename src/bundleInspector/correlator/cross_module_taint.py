"""Connect DOM taint flows across ES modules (TNT-08).

Per-file analysis cannot see that `import { selected } from "./origin.js"` names a value another
module read from `location.hash`. The taint rule therefore records two kinds of cross-module facts
per file -- exported bindings that hold a source value and sinks reached by a relatively imported
binding -- and `core.asset_analyzer` returns them, located like findings, as the file's
cross-module summary. After every file was analyzed this module links the summaries:

* a relative named import is followed only when its specifier resolves to exactly one analyzed
  file (same origin, exact path, then extension substitution, then a directory index); nothing is
  guessed from a base name or an alias;
* the verdict of a linked flow is the taint rule's own (`TaintFlowDetector.cross_module_flow`), so
  a flow split over two modules is judged like the same flow inside one file;
* a linked flow is an ordinary `taint_flow` finding of the importing file (evidence at the sink)
  that also names the source file (`metadata.source_location`, `metadata.flow_locations`).

Not followed in this version, and never linked: package specifiers, default and namespace imports,
dynamic `import()`, names a module only passes on (re-exports) and chains over more than two
modules. A sink that depends on such a re-export, or on a specifier that several analyzed files
answer of which one could supply the value, is disclosed by an event instead of a guess.

The work is linear in the size of the summaries: one specifier resolution per import sink, one
per import of each exporting module, and constant-time name lookups.
"""

from __future__ import annotations

import json
import uuid
from collections.abc import Iterable, Iterator, Mapping
from pathlib import PurePosixPath
from typing import TYPE_CHECKING, Any, NamedTuple
from urllib.parse import unquote, urljoin, urlsplit

from pydantic import ValidationError

from bundleInspector.storage.models import Evidence, Finding

if TYPE_CHECKING:
    from bundleInspector.rules.detectors.taint import TaintFlowDetector

# `stage_state` key under which a pipeline keeps its summaries across a resume.
SUMMARY_STATE_KEY = "cross_module_taint_summaries_v1"
# `stage_state` key: number of linked flows among the checkpointed findings. Linked flows are
# derived from the per-file results; a pipeline whose restored findings must be exactly those
# results removes them again on resume (`is_cross_module_flow`) and links afresh.
FLOW_COUNT_STATE_KEY = "cross_module_taint_flow_count"
CROSS_MODULE_COMPONENT = "cross_module_taint"
_FINDING_ID_NAMESPACE = uuid.UUID("5b9a3f0e-7f5c-5d5e-9f4b-2c1d6c0a8e11")
_CONFIDENCE_ORDER = ("low", "medium", "high")
# Schemes whose relative references resolve hierarchically; "" is a plain relative path.
_RESOLVABLE_SCHEMES = frozenset({"", "file", "http", "https"})
_MODULE_EXTENSIONS = (".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".mts", ".cts")
# A TypeScript source tree names its modules by the emitted file (`./a.js` for `a.ts`).
_SOURCE_EXTENSIONS = {
    ".js": (".ts", ".tsx"),
    ".jsx": (".tsx",),
    ".mjs": (".mts",),
    ".cjs": (".cts",),
}
_MAX_SUMMARY_RECORDS = 4096
_MAX_SPECIFIER_LENGTH = 2048


class AnalyzedFile(NamedTuple):
    """Identity of one analyzed file: its URL, the hash of its content and every other URL the
    same content was collected from."""

    url: str
    content_hash: str
    aliases: tuple[str, ...] = ()


def analyzed_files(assets: Iterable[Any]) -> list[AnalyzedFile]:
    """File identities of collected assets (`JSAsset`-like: url, content_hash, provenance)."""
    files = []
    for asset in assets:
        url = getattr(asset, "url", None)
        content_hash = getattr(asset, "content_hash", None)
        if not isinstance(url, str) or not url or not isinstance(content_hash, str) or not content_hash:
            continue
        aliases = {
            getattr(item, "url", None) for item in getattr(asset, "provenance", None) or ()
        }
        files.append(
            AnalyzedFile(
                url,
                content_hash,
                tuple(
                    sorted(alias for alias in aliases if isinstance(alias, str) and alias and alias != url)
                ),
            )
        )
    return files


# ------------------------------------------------------------------------------- summaries


def _is_text(value: object, *, empty: bool = True) -> bool:
    return isinstance(value, str) and (empty or bool(value))


def _is_count(value: object, *, minimum: int = 0) -> bool:
    return type(value) is int and minimum <= value <= (1 << 53) - 1


def _is_text_list(value: object) -> bool:
    return (
        isinstance(value, list)
        and len(value) <= _MAX_SUMMARY_RECORDS
        and all(isinstance(item, str) for item in value)
    )


_EXPORT_FIELDS = {
    "name": lambda value: _is_text(value, empty=False),
    "local": lambda value: _is_text(value, empty=False),
    "kind": lambda value: _is_text(value, empty=False),
    "step": _is_text,
    "source_line": lambda value: _is_count(value, minimum=1),
    "source_column": _is_count,
    "loc_prop": lambda value: value is None or isinstance(value, str),
    "sanitizers": _is_text_list,
    "approximate": lambda value: type(value) is bool,
    "assumptions": _is_text_list,
    "original_file_url": lambda value: value is None or isinstance(value, str),
    "original_line": lambda value: value is None or _is_count(value),
    "original_column": lambda value: value is None or _is_count(value),
}
_SINK_FIELDS = {
    "specifier": lambda value: _is_text(value, empty=False) and len(value) <= _MAX_SPECIFIER_LENGTH,
    "imported": lambda value: _is_text(value, empty=False),
    "local": lambda value: _is_text(value, empty=False),
    "sink": lambda value: _is_text(value, empty=False),
    "sink_attr": _is_text,
    "sink_line": lambda value: _is_count(value, minimum=1),
    "sink_column": _is_count,
    "sink_source": _is_text,
    "member_path": _is_text_list,
    "string_coerced": lambda value: type(value) is bool,
    "sanitizers": _is_text_list,
    "approximate": lambda value: type(value) is bool,
    "assumptions": _is_text_list,
    "nav_filtered": lambda value: type(value) is bool,
    "sink_profile": lambda value: value is None or isinstance(value, str),
    "sink_surfaced": lambda value: type(value) is bool,
    "evidence": lambda value: isinstance(value, dict),
    "metadata": lambda value: isinstance(value, dict),
}


def _valid_records(value: object, fields: Mapping[str, Any]) -> bool:
    return (
        isinstance(value, list)
        and len(value) <= _MAX_SUMMARY_RECORDS
        and all(
            isinstance(record, dict)
            and all(name in record and check(record[name]) for name, check in fields.items())
            for record in value
        )
    )


def _valid_summary(summary: object, version: int) -> bool:
    """Whether `summary` has the exact shape `core.asset_analyzer` produces for this version."""
    if not isinstance(summary, dict) or summary.get("version") != version:
        return False
    if not _is_text(summary.get("file_url"), empty=False) or not _is_text(
        summary.get("file_hash"), empty=False
    ):
        return False
    if type(summary.get("is_first_party")) is not bool:
        return False
    if not _valid_records(summary.get("exports", []), _EXPORT_FIELDS):
        return False
    sinks = summary.get("import_sinks", [])
    if not _valid_records(sinks, _SINK_FIELDS):
        return False
    if sinks and not isinstance(summary.get("file_metadata"), dict):
        return False
    for sink in sinks:
        try:
            evidence = Evidence.model_validate(sink["evidence"])
        except ValidationError:
            return False
        if (evidence.file_url, evidence.file_hash, evidence.line, evidence.column) != (
            summary["file_url"],
            summary["file_hash"],
            sink["sink_line"],
            sink["sink_column"],
        ):
            return False
    return (
        _is_text_list(summary.get("indirect_exports", []))
        and _is_text_list(summary.get("relative_imports", []))
        and type(summary.get("export_all", False)) is bool
    )


class CrossModuleSummaries:
    """One cross-module summary per analyzed file version, keyed by (content hash, URL).

    Adding the summary of a file again (a retried or re-analyzed asset) replaces the earlier
    one, so a retry can never duplicate a link.
    """

    def __init__(self) -> None:
        self._summaries: dict[tuple[str, str], dict[str, Any]] = {}
        self.rejected = 0

    def __len__(self) -> int:
        return len(self._summaries)

    def __iter__(self) -> Iterator[dict[str, Any]]:
        for key in sorted(self._summaries):
            yield self._summaries[key]

    def add(self, summary: object) -> bool:
        """Keep `summary` (the value analysis returned for one asset); False for no summary.

        A value that is not a well-formed summary of this version is counted in `rejected` and
        never used for a link.
        """
        if summary is None:
            return False
        from bundleInspector.rules.detectors.taint import MODULE_FACTS_VERSION

        if not _valid_summary(summary, MODULE_FACTS_VERSION):
            self.rejected += 1
            return False
        assert isinstance(summary, dict)
        self._summaries[summary["file_hash"], summary["file_url"]] = summary
        return True

    def to_state(self) -> list[dict[str, Any]]:
        """JSON data for a checkpoint, in a deterministic order."""
        return list(self)

    def restore(self, state: object) -> None:
        """Add the summaries of `to_state` output read back from a checkpoint.

        Anything else (an older layout, a damaged entry) is rejected entry by entry.
        """
        if state is None:
            return
        if not isinstance(state, list):
            self.rejected += 1
            return
        for summary in state:
            self.add(summary)


# ------------------------------------------------------------------------------- resolution


class _Location(NamedTuple):
    scheme: str
    netloc: str
    path: str


def _location(url: str) -> _Location | None:
    """Comparable location of a file URL; None when relative references cannot be resolved."""
    if "\\" in url:
        return None
    parts = urlsplit(url)
    if parts.scheme.lower() not in _RESOLVABLE_SCHEMES:
        return None
    return _Location(parts.scheme.lower(), parts.netloc.lower(), unquote(parts.path))


class _FileIndex:
    """Analyzed files by location. A location resolves only to exactly one file content."""

    def __init__(self, files: Iterable[AnalyzedFile]) -> None:
        self.identities: set[tuple[str, str]] = set()
        # location -> content hash -> the (lowest) URL that content was collected from there
        self._by_location: dict[_Location, dict[str, str]] = {}
        for file in files:
            self.identities.add((file.url, file.content_hash))
            for url in (file.url, *file.aliases):
                location = _location(url)
                if location is None:
                    continue
                contents = self._by_location.setdefault(location, {})
                contents[file.content_hash] = min(url, contents.get(file.content_hash, url))

    def resolve(
        self, importer_url: str, specifier: str
    ) -> tuple[str | None, str | None, tuple[str, ...]]:
        """(content hash, resolved URL, rival hashes) for a relative specifier of `importer_url`.

        One analyzed content answers the specifier: its hash and URL, no rivals. Several different
        contents answer it at the same rank: no hash and no URL, their hashes as rivals.
        """
        base = _location(importer_url)
        if base is None or not specifier.startswith(("./", "../")):
            return None, None, ()
        target_url = urljoin(importer_url.split("#", 1)[0].split("?", 1)[0], specifier)
        target = _location(target_url)
        if target is None or (target.scheme, target.netloc) != (base.scheme, base.netloc):
            return None, None, ()
        suffix = PurePosixPath(target.path).suffix.lower()
        ranks: list[list[str]] = [[target.path]]
        if suffix in _SOURCE_EXTENSIONS:
            stem = target.path[: -len(suffix)]
            ranks.append([stem + extension for extension in _SOURCE_EXTENSIONS[suffix]])
        elif suffix not in _MODULE_EXTENSIONS:
            ranks.append([target.path + extension for extension in _MODULE_EXTENSIONS])
            directory = target.path.rstrip("/")
            ranks.append([f"{directory}/index{extension}" for extension in _MODULE_EXTENSIONS])
        for paths in ranks:
            candidates: dict[str, str] = {}
            for path in paths:
                for content_hash, url in self._by_location.get(target._replace(path=path), {}).items():
                    candidates.setdefault(content_hash, url)
            if len(candidates) == 1:
                ((content_hash, url),) = candidates.items()
                return content_hash, url, ()
            if candidates:
                return None, None, tuple(sorted(candidates))
        return None, None, ()


# ------------------------------------------------------------------------------- linking


def _meets_threshold(confidence: str, min_confidence: str) -> bool:
    """The rule engine's confidence threshold (unknown values never drop a finding)."""
    try:
        value = _CONFIDENCE_ORDER.index(confidence.lower())
    except ValueError:
        return True
    try:
        minimum = _CONFIDENCE_ORDER.index(min_confidence.strip().lower())
    except ValueError:
        minimum = 0
    return value >= minimum


def _mapped(file_url: str, line: object, column: object, original_url: object) -> dict[str, Any] | None:
    if not _is_count(line, minimum=1) or not _is_count(column):
        return None
    return {
        "file_url": original_url if isinstance(original_url, str) and original_url else file_url,
        "line": line,
        "column": column,
    }


def _anchor(
    file_url: str,
    file_hash: str,
    line: int,
    column: int,
    original: dict[str, Any] | None,
) -> dict[str, Any]:
    anchor: dict[str, Any] = {
        "file_url": file_url,
        "file_hash": file_hash,
        "line": line,
        "column": column,
        "coordinate_space": "analyzed",
    }
    if original is not None:
        anchor["original"] = original
    return anchor


def _flow_key(metadata: Mapping[str, Any], evidence: Evidence) -> tuple[Any, ...]:
    """Identity of one linked flow: its sink occurrence and its source occurrence."""
    source = metadata.get("source_location")
    source = source if isinstance(source, dict) else {}
    link = metadata.get("module_link")
    link = link if isinstance(link, dict) else {}
    return (
        evidence.file_url,
        evidence.file_hash,
        evidence.line,
        evidence.column,
        metadata.get("sink"),
        metadata.get("sink_attr"),
        metadata.get("sink_source"),
        source.get("file_url"),
        source.get("file_hash"),
        source.get("line"),
        source.get("column"),
        link.get("exported"),
        link.get("local"),
    )


def is_cross_module_flow(finding: Finding) -> bool:
    """Whether `finding` is a flow this module linked (not a per-file analysis result)."""
    return (
        finding.value_type == "taint_flow"
        and isinstance(finding.metadata, dict)
        and finding.metadata.get("cross_module") is True
    )


def _event(reason: str, count: int, *, surfaced: bool = False) -> dict[str, Any]:
    """One `analysis_incomplete` event. `surfaced`: every affected sink is still reported by a
    sink indicator of its file, so the unfollowed link records uncertainty, not a lost site."""
    event: dict[str, Any] = {
        "component": CROSS_MODULE_COMPONENT,
        "reason": reason,
        "partial_results": True,
        "affected_count": count,
    }
    if surfaced:
        event["coverage_preserved"] = True
    return event


def _unfollowed(reason: str, surfaced: list[bool]) -> list[dict[str, Any]]:
    """Events for links that were not followed, split by whether their sink is still reported."""
    return [
        _event(reason, count, surfaced=kept)
        for kept in (True, False)
        if (count := surfaced.count(kept))
    ]


class _Exporter(NamedTuple):
    """What the modules with one content offer to importers.

    Facts depend on the content alone, so every summary of a content hash names the same
    exports; the summaries differ only in where that content was analyzed.
    """

    # URL the content was analyzed at -> its summary (in registry order).
    summaries: dict[str, dict[str, Any]]
    # Names exported as a source value / names the module only passes on / `export *`.
    exported: frozenset[str]
    passed_on: frozenset[str]
    passes_all: bool

    def supplies(self, name: str) -> bool:
        """Whether a module with this content could give an importer a source value `name`."""
        return name in self.exported or name in self.passed_on or self.passes_all


def _exporters(summaries: Iterable[dict[str, Any]]) -> dict[str, _Exporter]:
    """Exporting modules by content hash."""
    exporters: dict[str, _Exporter] = {}
    for summary in summaries:
        if not (
            summary.get("exports") or summary.get("indirect_exports") or summary.get("export_all")
        ):
            continue
        known = exporters.get(summary["file_hash"])
        if known is None:
            exporters[summary["file_hash"]] = _Exporter(
                {summary["file_url"]: summary},
                frozenset(record["name"] for record in summary.get("exports", [])),
                frozenset(summary.get("indirect_exports", [])),
                summary.get("export_all", False) is True,
            )
        else:
            known.summaries[summary["file_url"]] = summary
    return exporters


class _Module(NamedTuple):
    """One exporting module at the location an import resolved to."""

    summary: dict[str, Any]
    # Export records by exported name.
    records: dict[str, list[dict[str, Any]]]
    # Contents the module imports itself (its relative specifiers that resolve).
    imports: frozenset[str]


def _module(index: _FileIndex, url: str, exporter: _Exporter) -> _Module:
    # The summary of the content as analyzed at the resolved URL, else its first one.
    summary = exporter.summaries.get(url) or next(iter(exporter.summaries.values()))
    records: dict[str, list[dict[str, Any]]] = {name: [] for name in exporter.exported}
    for record in summary.get("exports", []):
        records.setdefault(record["name"], []).append(record)
    return _Module(
        summary,
        records,
        frozenset(
            content_hash
            for specifier in summary.get("relative_imports", [])
            if (content_hash := index.resolve(url, specifier)[0]) is not None
        ),
    )


def link_cross_module_flows(
    summaries: CrossModuleSummaries,
    files: Iterable[AnalyzedFile],
    *,
    min_confidence: str = "low",
) -> tuple[list[Finding], list[dict[str, Any]]]:
    """Findings for every source value one analyzed module exports to a sink in another.

    Deterministic: the result depends only on the set of summaries and files, never on the order
    in which they were analyzed or passed. A summary of a file version that is not among `files`
    (a stale hash) takes no part.
    """
    events: list[dict[str, Any]] = []
    if summaries.rejected:
        events.append(_event("summary_invalid", summaries.rejected))
    index = _FileIndex(files)
    current = [
        summary
        for summary in summaries
        if (summary["file_url"], summary["file_hash"]) in index.identities
    ]
    exporters = _exporters(current)
    importers = [summary for summary in current if summary.get("import_sinks")]
    if not importers or not exporters:
        return [], events

    from bundleInspector.rules.detectors.taint import TaintFlowDetector

    ambiguous: list[bool] = []
    indirect: list[bool] = []
    flows: dict[tuple[Any, ...], Finding] = {}
    # Exporting modules by (resolved URL, content hash), prepared once for all their sinks.
    modules: dict[tuple[str, str], _Module] = {}
    for importer in importers:
        importer_url = importer["file_url"]
        importer_hash = importer["file_hash"]
        for sink in importer["import_sinks"]:
            target_hash, target_url, rivals = index.resolve(importer_url, sink["specifier"])
            name = sink["imported"]
            if rivals:
                # Several analyzed files answer the specifier, so none is linked. That is worth a
                # disclosure only when one of them could have supplied the value.
                if any(
                    (rival := exporters.get(content_hash)) is not None and rival.supplies(name)
                    for content_hash in rivals
                ):
                    ambiguous.append(sink["sink_surfaced"])
                continue
            if target_hash is None or target_url is None or target_hash == importer_hash:
                continue
            offered = exporters.get(target_hash)
            if offered is None:
                continue
            if name not in offered.exported:
                if name in offered.passed_on or offered.passes_all:
                    indirect.append(sink["sink_surfaced"])
                continue
            module = modules.get((target_url, target_hash))
            if module is None:
                module = modules[target_url, target_hash] = _module(index, target_url, offered)
            # A direct import cycle: the exporting module imports the importing one.
            circular = importer_hash in module.imports
            for exported in module.records[name]:
                finding = _linked_finding(
                    TaintFlowDetector, importer, sink, module.summary, exported, circular=circular
                )
                if finding is None or not _meets_threshold(finding.confidence.value, min_confidence):
                    continue
                flows.setdefault(_flow_key(finding.metadata, finding.evidence), finding)
    events.extend(_unfollowed("import_target_ambiguous", ambiguous))
    events.extend(_unfollowed("re_export_not_followed", indirect))
    ordered = sorted(flows, key=lambda key: json.dumps(key, sort_keys=True, default=str))
    return [flows[key] for key in ordered], events


def _linked_finding(
    detector: type[TaintFlowDetector],
    importer: Mapping[str, Any],
    sink: Mapping[str, Any],
    exporter: Mapping[str, Any],
    exported: Mapping[str, Any],
    *,
    circular: bool,
) -> Finding | None:
    source_url = exporter["file_url"]
    source_name = PurePosixPath(unquote(urlsplit(source_url).path)).name or source_url
    result = detector.cross_module_flow(exported, sink, source_module=source_name, circular=circular)
    if result is None:
        return None
    evidence = Evidence.model_validate(sink["evidence"])
    source_original = _mapped(
        source_url,
        exported["original_line"],
        exported["original_column"],
        exported["original_file_url"],
    )
    source_location: dict[str, Any] = {
        "file_url": source_url,
        "file_hash": exporter["file_hash"],
        "line": exported["source_line"],
        "column": exported["source_column"],
    }
    if source_original is not None:
        source_location["original_file_url"] = source_original["file_url"]
        source_location["original_line"] = source_original["line"]
        source_location["original_column"] = source_original["column"]
    metadata: dict[str, Any] = {
        **result.metadata,
        "is_first_party": importer["is_first_party"],
        "source_location": source_location,
        "module_link": {
            "specifier": sink["specifier"],
            "imported": sink["imported"],
            "local": sink["local"],
            "exported": exported["name"],
            "import_line": sink.get("import_line"),
            "export_line": exported.get("export_line"),
        },
        "flow_locations": {
            "source": _anchor(
                source_url,
                exporter["file_hash"],
                exported["source_line"],
                exported["source_column"],
                source_original,
            ),
            "sink": _anchor(
                evidence.file_url,
                evidence.file_hash,
                evidence.line,
                evidence.column,
                _mapped(
                    evidence.file_url,
                    evidence.original_line,
                    evidence.original_column,
                    evidence.original_file_url,
                ),
            ),
        },
    }
    # The annotations every finding of the importing file carries (never overriding the verdict).
    for key, value in sink["metadata"].items():
        metadata.setdefault(key, value)
    for key, value in importer.get("file_metadata", {}).items():
        metadata.setdefault(key, value)
    finding = Finding(
        rule_id=result.rule_id,
        category=result.category,
        severity=result.severity,
        confidence=result.confidence,
        title=result.title,
        description=result.description,
        evidence=evidence,
        extracted_value=result.extracted_value,
        value_type=result.value_type,
        tags=list(result.tags),
        metadata=metadata,
    )
    # The same link gets the same id in every run, whatever the analysis order.
    finding.id = str(
        uuid.uuid5(
            _FINDING_ID_NAMESPACE,
            json.dumps(_flow_key(metadata, evidence), sort_keys=True, default=str),
        )
    )
    return finding


def new_cross_module_flows(
    findings: Iterable[Finding],
    summaries: CrossModuleSummaries,
    files: Iterable[AnalyzedFile],
    *,
    min_confidence: str = "low",
) -> tuple[list[Finding], list[dict[str, Any]]]:
    """The linked flows `findings` does not contain yet, and the link events.

    The caller appends them to `findings` before it builds the correlation graph. A flow that is
    already present (a resumed job whose checkpoint was written after the link step) is never
    returned again. `findings` is only read, and only when there is a link. Events have the
    `analysis_incomplete` shape and name links that were not followed.
    """
    linked, events = link_cross_module_flows(summaries, files, min_confidence=min_confidence)
    if not linked:
        return [], events
    present = {
        _flow_key(finding.metadata, finding.evidence)
        for finding in findings
        if is_cross_module_flow(finding)
    }
    return (
        [
            finding
            for finding in linked
            if _flow_key(finding.metadata, finding.evidence) not in present
        ],
        events,
    )
