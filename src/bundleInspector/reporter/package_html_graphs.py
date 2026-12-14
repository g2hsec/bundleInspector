"""Disk-backed graph and route sections for sanitized native package HTML.

The tables retain ordinal relationships and sorted scalar facts. A rendered
group's growing child arrays remain SQL views rather than Python lists.
"""

from __future__ import annotations

import json
from collections.abc import Callable, Iterator, Mapping
from types import SimpleNamespace
from typing import Any, TypeVar, cast

from bundleInspector.correlator.api_map import APIMapBuilder, APIRoute
from bundleInspector.reporter import chain_view as chains
from bundleInspector.reporter import dashboard_viewmodel as native
from bundleInspector.reporter.package_html_index import HTMLIndex, PackageHTMLIndexError
from bundleInspector.reporter.package_output import _record_model
from bundleInspector.reporter.streaming import iter_json_chunks
from bundleInspector.reporter.wordlist_reporter import WordlistReporter
from bundleInspector.storage.atomic import UnsafePathError

Records = Callable[[str], Iterator[Any]]
_Section = TypeVar("_Section")
_FATAL = (PackageHTMLIndexError, OSError, UnsafePathError)


def _exec(index: HTMLIndex, statement: str, parameters: tuple = ()) -> None:
    index.execute(statement, parameters).close()


def _schema(index: HTMLIndex, *statements: str) -> None:
    for statement in statements:
        _exec(index, statement)


def _text(value: bytes) -> str:
    return value.decode("utf-8", "surrogatepass")


def _strings(index: HTMLIndex, sql: str, args: tuple = ()) -> list[str]:
    return index.array(sql, args, project=lambda row: _text(row[0]))


def _integers(index: HTMLIndex, sql: str, args: tuple = ()) -> list[int]:
    return index.array(sql, args, project=lambda row: row[0])


def _finding(index: HTMLIndex, ordinal: int) -> Any:
    row = index.one("SELECT payload FROM findings WHERE ordinal=?", (ordinal,))
    if row is None:
        raise PackageHTMLIndexError("HTML graph finding ordinal is unavailable")
    return _record_model("findings", index.load(row[0]))


def _finding_ordinal(index: HTMLIndex, finding_id: str) -> int | None:
    return cast(int | None, index.scalar("SELECT ordinal FROM finding_ids WHERE id=?", (index.key(finding_id),)))


def _component(
    index: HTMLIndex, name: str, errors: list[dict[str, str]],
    build: Callable[[], _Section], empty: _Section,
) -> _Section:
    try:
        return build()
    except Exception as exc:
        if isinstance(exc, _FATAL):
            raise
        # The disposable index deliberately has no rollback journal. A failed
        # component's dedicated tables remain private and are never exposed;
        # the owner retires the complete workspace after output or failure.
        native._record_derived_error(errors, name, exc)
        return empty


def _api_map(index: HTMLIndex, header: Any, records: Records) -> Mapping[str, Any]:
    _schema(index,
        "CREATE TABLE hg_api_domains (domain BLOB PRIMARY KEY, base BLOB NOT NULL) WITHOUT ROWID",
        "CREATE TABLE hg_api_nodes (id INTEGER PRIMARY KEY, domain BLOB NOT NULL, parent INTEGER NOT NULL, "
        "segment BLOB NOT NULL, UNIQUE(domain,parent,segment))",
        "CREATE TABLE hg_api_methods (node INTEGER, value BLOB, PRIMARY KEY(node,value)) WITHOUT ROWID",
        "CREATE TABLE hg_api_sources (node INTEGER, value BLOB, PRIMARY KEY(node,value)) WITHOUT ROWID",
        "CREATE TABLE hg_api_findings (node INTEGER, ordinal INTEGER, PRIMARY KEY(node,ordinal)) WITHOUT ROWID",
        "CREATE TABLE hg_api_targets (node INTEGER, value BLOB, PRIMARY KEY(node,value)) WITHOUT ROWID",
        "CREATE TABLE hg_api_params (node INTEGER, name BLOB, sequence INTEGER, payload BLOB, "
        "PRIMARY KEY(node,name)) WITHOUT ROWID",
        "CREATE INDEX hg_api_param_order ON hg_api_params(node,sequence)",
    )
    builder = APIMapBuilder(include_finding_indexes=True)
    builder.bind_targets(header)
    sequence = 0
    max_depth = 0
    for ordinal, finding in enumerate(records("findings")):
        if not native.is_replayable_http_finding(finding) or not finding.extracted_value:
            continue
        for location in builder.endpoint_locations(finding):
            if not location.path:
                continue
            domain_key = index.key(location.domain)
            _exec(index, "INSERT OR IGNORE INTO hg_api_domains VALUES (?,?)", (
                domain_key, index.key(location.base_url),
            ))
            normalized = builder._normalize_path(location.path)
            segments = [segment for segment in normalized.split("/") if segment]
            max_depth = max(max_depth, len(segments))
            if not segments:
                continue
            parent = 0
            for segment in segments:
                segment_key = index.key(segment)
                _exec(index, "INSERT OR IGNORE INTO hg_api_nodes(domain,parent,segment) VALUES (?,?,?)",
                      (domain_key, parent, segment_key))
                parent = index.scalar("SELECT id FROM hg_api_nodes WHERE domain=? AND parent=? AND segment=?",
                                      (domain_key, parent, segment_key))
            route = APIRoute(path=normalized)
            route.add_method((finding.metadata or {}).get("method", "GET"))
            method = next(iter(route.methods))
            _exec(index, "INSERT OR IGNORE INTO hg_api_methods VALUES (?,?)", (parent, index.key(method)))
            _exec(index, "INSERT OR IGNORE INTO hg_api_findings VALUES (?,?)", (parent, ordinal))
            _exec(index, "INSERT OR IGNORE INTO hg_api_sources VALUES (?,?)",
                  (parent, index.key(finding.evidence.file_url)))
            for target_id in location.target_ids:
                _exec(index, "INSERT OR IGNORE INTO hg_api_targets VALUES (?,?)", (parent, index.key(target_id)))
            builder._extract_parameters(route, normalized, location.query, finding)
            for parameter in route.parameters:
                value = {"name": parameter.name, "in": parameter.location}
                if parameter.example:
                    value["example"] = parameter.example
                _exec(index, "INSERT OR IGNORE INTO hg_api_params VALUES (?,?,?,?)", (
                    parent, index.key(parameter.name), sequence, index.dump(value),
                ))
                sequence += 1

    def routes(domain: bytes, parent: int) -> Mapping[str, Any]:
        def project(row: tuple[Any, ...]) -> tuple[str, dict[str, Any]]:
            node, segment = row
            result: dict[str, Any] = {}
            methods = _strings(index, "SELECT value FROM hg_api_methods WHERE node=? ORDER BY value", (node,))
            if methods:
                result["methods"] = methods
            findings = _integers(index, "SELECT ordinal FROM hg_api_findings WHERE node=? ORDER BY ordinal", (node,))
            if findings:
                result["finding_indexes"] = findings
            target_ids = _strings(index, "SELECT value FROM hg_api_targets WHERE node=? ORDER BY value", (node,))
            if target_ids:
                result["target_ids"] = target_ids
            parameters = index.array("SELECT payload FROM hg_api_params WHERE node=? ORDER BY sequence",
                                     (node,), project=lambda item: index.load(item[0]))
            if parameters:
                result["parameters"] = parameters
            sources = _strings(index, "SELECT value FROM hg_api_sources WHERE node=? ORDER BY value LIMIT 5", (node,))
            if sources:
                result["sources"] = sources
            children = routes(domain, node)
            if children:
                result["children"] = children
            return _text(segment), result
        return index.mapping("SELECT id,segment FROM hg_api_nodes WHERE domain=? AND parent=? ORDER BY segment",
                             (domain, parent), project=project)

    def domain_row(row: tuple[Any, ...]) -> tuple[str, dict[str, Any]]:
        domain, base = row
        count = index.scalar(
            "SELECT count(*) FROM hg_api_nodes n WHERE domain=? AND EXISTS "
            "(SELECT 1 FROM hg_api_methods m WHERE m.node=n.id)", (domain,),
        )
        return _text(domain), {"domain": _text(domain), "base_url": _text(base),
                               "total_endpoints": count, "routes": routes(domain, 0)}

    result = index.mapping("SELECT domain,base FROM hg_api_domains ORDER BY domain", project=domain_row)
    if max_depth > 64:
        # Legacy trie construction/JSON conversion catches recursion here. Do
        # not defer a deep-tree traversal failure until final HTML publication.
        for _chunk in iter_json_chunks(result, ensure_ascii=False):
            pass
    return result


def _tuple_compare(left: str, right: str) -> int:
    a, b = tuple(json.loads(left)), tuple(json.loads(right))
    if a == b:
        return 0
    return -1 if a < b else 1


def _line_key(index: HTMLIndex, value: Any) -> bytes:
    # Membership in confirmed_sinks uses Python equality: True, 1 and 1.0
    # identify the same sink. Lists/dicts must retain the native TypeError.
    hash(value)
    if isinstance(value, (int, float)):
        numerator, denominator = value.as_integer_ratio()
        return f"number:{numerator}/{denominator}".encode("ascii")
    if isinstance(value, str):
        return b"string:" + index.key(value)
    if value is None:
        return b"none"
    # Authenticated package metadata is JSON; a tuple can only arise from a
    # caller outside that path, where preserving Python tuple equality is easy.
    if isinstance(value, tuple):
        return b"tuple:" + index.dump([_line_key(index, part).hex() for part in value])
    raise TypeError("unsupported sink line value")


def _taint_chains(index: HTMLIndex, records: Records) -> list:
    index.collation("HG_PYTHON", _tuple_compare)
    _schema(index,
        "CREATE TABLE hg_chain_indicators (url BLOB,digest BLOB,line BLOB,value_type BLOB,value BLOB,id BLOB,"
        "ordinal INTEGER,PRIMARY KEY(url,digest,line,value_type,value,id,ordinal)) WITHOUT ROWID",
        "CREATE TABLE hg_chain_uploads (url BLOB,digest BLOB,sort_key TEXT,ordinal INTEGER,payload BLOB)",
        "CREATE INDEX hg_chain_upload_asset ON hg_chain_uploads(url,digest,ordinal)",
        "CREATE TABLE hg_chain_upload_ranks (url BLOB,digest BLOB,rank INTEGER,ordinal INTEGER,"
        "PRIMARY KEY(url,digest,rank)) WITHOUT ROWID",
        "CREATE TABLE hg_chain_upload_groups (url BLOB,digest BLOB,PRIMARY KEY(url,digest)) WITHOUT ROWID",
        "CREATE TABLE hg_chain_endpoints (url BLOB,digest BLOB,value BLOB,ordinal INTEGER,"
        "PRIMARY KEY(url,digest,value,ordinal)) WITHOUT ROWID",
        "CREATE TABLE hg_chain_confirmed (url BLOB,digest BLOB,line BLOB,PRIMARY KEY(url,digest,line)) WITHOUT ROWID",
        "CREATE TABLE hg_chains (ordinal INTEGER PRIMARY KEY,sort_key TEXT,url BLOB,digest BLOB,payload BLOB)",
        "CREATE TABLE hg_chain_ranks (rank INTEGER PRIMARY KEY,ordinal INTEGER)",
    )
    for ordinal, finding in enumerate(records("findings")):
        url, digest = index.key(chains._file(finding)), index.key(chains._file_hash(finding))
        value_type, value, line = finding.value_type, finding.extracted_value, chains._line(finding)
        if value_type in chains._SINK_INDICATOR_TYPES:
            _exec(index, "INSERT INTO hg_chain_indicators VALUES (?,?,?,?,?,?,?)", (
                url, digest, _line_key(index, line), index.key(value_type), index.key(value),
                index.key(finding.id), ordinal,
            ))
        if chains._cat(finding) == "upload":
            values = (value_type, value, line)
            _exec(index, "INSERT INTO hg_chain_uploads VALUES (?,?,?,?,?)",
                  (url, digest, index.dump(values).decode("ascii"), ordinal, index.dump(values)))
        if native.is_replayable_http_finding(finding):
            _exec(index, "INSERT INTO hg_chain_endpoints VALUES (?,?,?,?)",
                  (url, digest, index.key(value), ordinal))

    sequence = 0

    def prepare_uploads(url: bytes, digest: bytes) -> None:
        if index.one("SELECT 1 FROM hg_chain_upload_groups WHERE url=? AND digest=?", (url, digest)) is not None:
            return
        # Native tuple comparisons run only in a read-only query. A semantic
        # comparator error cannot interrupt a SQLite B-tree mutation. The sort
        # uses temporary work over quota-admitted keys; the main database quota
        # is not a separate byte cap on SQLite's auxiliary sorting files.
        for rank, (ordinal,) in enumerate(index.rows(
            "SELECT ordinal FROM hg_chain_uploads WHERE url=? AND digest=? "
            "ORDER BY sort_key COLLATE HG_PYTHON,ordinal", (url, digest),
        )):
            _exec(index, "INSERT INTO hg_chain_upload_ranks VALUES (?,?,?,?)", (url, digest, rank, ordinal))
        _exec(index, "INSERT INTO hg_chain_upload_groups VALUES (?,?)", (url, digest))

    def append(chain: dict) -> None:
        nonlocal sequence
        sort_key = (
            0 if chain["kind"] == "confirmed" else 1, 1 if chain.get("third_party") else 0,
            chains._SEV_RANK.get(chain["severity"], 5), chain["file"], chain["file_hash"],
            chain["sink_line"], chain.get("sink", ""), chain.get("source_line", 0),
            chain.get("upload_line", 0), chain.get("upload", ""),
        )
        _exec(index, "INSERT INTO hg_chains VALUES (?,?,?,?,?)", (
            sequence, index.dump(sort_key).decode("ascii"), index.key(chain["file"]),
            index.key(chain["file_hash"]), index.dump(chain),
        ))
        sequence += 1

    for finding_index, finding in enumerate(records("findings")):
        if finding.value_type != "taint_flow":
            continue
        md = finding.metadata or {}
        file, file_digest = chains._file(finding), chains._file_hash(finding)
        url_key, hash_key = index.key(file), index.key(file_digest)
        line = md.get("sink_line") or chains._line(finding)
        line_key = _line_key(index, line)
        _exec(index, "INSERT OR IGNORE INTO hg_chain_confirmed VALUES (?,?,?)", (url_key, hash_key, line_key))
        indicator = index.scalar(
            "SELECT value_type FROM hg_chain_indicators WHERE url=? AND digest=? AND line=? "
            "ORDER BY value_type,value,id,ordinal LIMIT 1", (url_key, hash_key, line_key),
        )
        prepare_uploads(url_key, hash_key)
        append({
            "kind": "confirmed",
            **({"finding_index": finding_index} if "flow_locations" in md else {}),
            "proof_scope": "static_dataflow",
            "execution": "unverified", "security_impact": "unverified",
            "meaning": finding.meaning.model_dump(mode="json"),
            "file": file, "file_hash": file_digest, "third_party": chains._vendor_of(file),
            "severity": getattr(finding.severity, "value", "medium"),
            "confidence": getattr(finding.confidence, "value", "medium"),
            "source_kind": md.get("source_kind", ""), "source_line": md.get("source_line", 0),
            "sink": md.get("sink", ""), "sink_line": line, "sink_attr": md.get("sink_attr", ""),
            "sink_source": md.get("sink_source", ""), "flow_path": list(md.get("flow_path", []) or []),
            "indicator": _text(indicator) if indicator is not None else None,
        })
    for correlation in records("correlations"):
        if native._enum_value(correlation.edge_type) != "taint":
            continue
        source = _finding_ordinal(index, correlation.source_finding_id)
        target = _finding_ordinal(index, correlation.target_finding_id)
        if source is None or target is None:
            continue
        src, tgt = _finding(index, source), _finding(index, target)
        sink = tgt if chains._cat(tgt) == "sink" else src if chains._cat(src) == "sink" else None
        if sink is None:
            continue
        origin = src if sink is tgt else tgt
        file, file_digest, line = chains._file(sink), chains._file_hash(sink), chains._line(sink)
        if index.one("SELECT 1 FROM hg_chain_confirmed WHERE url=? AND digest=? AND line=?", (
            index.key(file), index.key(file_digest), _line_key(index, line),
        )) is not None:
            continue
        append({
            "kind": "candidate", "proof_scope": "heuristic_correlation",
            "execution": "unverified", "security_impact": "unverified",
            "file": file, "file_hash": file_digest, "third_party": chains._vendor_of(file),
            "severity": getattr(sink.severity, "value", "medium"), "confidence": "medium",
            "sink": sink.value_type, "sink_line": line,
            "sink_source": (sink.metadata or {}).get("sink_source", ""),
            "source_cat": chains._cat(origin) or "source", "upload": origin.extracted_value,
            "upload_line": chains._line(origin), "reasoning": correlation.reasoning,
        })
    for rank, (ordinal,) in enumerate(index.rows(
        "SELECT ordinal FROM hg_chains ORDER BY sort_key COLLATE HG_PYTHON,ordinal",
    )):
        _exec(index, "INSERT INTO hg_chain_ranks VALUES (?,?)", (rank, ordinal))

    def project(row: tuple[Any, ...]) -> dict[str, Any]:
        url, digest, payload = row
        result = index.load(payload)
        if result["kind"] == "confirmed":
            result["uploads"] = index.array(
                "SELECT u.payload FROM hg_chain_upload_ranks r JOIN hg_chain_uploads u "
                "ON u.url=r.url AND u.digest=r.digest AND u.ordinal=r.ordinal "
                "WHERE r.url=? AND r.digest=? ORDER BY r.rank", (url, digest),
                project=lambda item: index.load(item[0]),
            )
            result["endpoints"] = _strings(index,
                "SELECT value FROM hg_chain_endpoints WHERE url=? AND digest=? ORDER BY value,ordinal", (url, digest))
        return cast(dict[str, Any], result)
    return index.array("SELECT c.url,c.digest,c.payload FROM hg_chain_ranks r "
                       "JOIN hg_chains c ON c.ordinal=r.ordinal ORDER BY r.rank",
                       project=project)


def _correlation_graph(index: HTMLIndex, records: Records) -> dict:
    _schema(index,
        "CREATE TABLE hg_edges (source INTEGER,target INTEGER,first_seen INTEGER,weight INTEGER,directed INTEGER,"
        "PRIMARY KEY(source,target)) WITHOUT ROWID",
        "CREATE INDEX hg_edge_order ON hg_edges(first_seen)",
        "CREATE TABLE hg_edge_values (source INTEGER,target INTEGER,kind TEXT,value BLOB,ordinal INTEGER,rank INTEGER,"
        "PRIMARY KEY(source,target,kind,value,ordinal)) WITHOUT ROWID",
        "CREATE INDEX hg_edge_confidence ON hg_edge_values(source,target,kind,rank,value)",
        "CREATE TABLE hg_graph_refs (ordinal INTEGER PRIMARY KEY)",
        "CREATE TABLE hg_graph_nodes (ordinal INTEGER PRIMARY KEY,payload BLOB)",
        "CREATE TABLE hg_graph_clusters (ordinal INTEGER PRIMARY KEY,payload BLOB)",
        "CREATE TABLE hg_cluster_members (cluster INTEGER,position INTEGER,finding INTEGER,"
        "PRIMARY KEY(cluster,position)) WITHOUT ROWID",
    )
    for ordinal, correlation in enumerate(records("correlations")):
        source = _finding_ordinal(index, correlation.source_finding_id)
        target = _finding_ordinal(index, correlation.target_finding_id)
        if source is None or target is None or source == target:
            continue
        edge_type = native._enum_value(correlation.edge_type)
        if not edge_type or edge_type == "env":
            continue
        directed = edge_type not in native._SYMMETRIC_EDGE_TYPES
        if not directed and target < source:
            source, target = target, source
        _exec(index, "INSERT INTO hg_edges VALUES (?,?,?,1,?) ON CONFLICT(source,target) DO UPDATE SET "
              "weight=weight+1,directed=max(directed,excluded.directed)", (source, target, ordinal, int(directed)))
        for ref in (source, target):
            _exec(index, "INSERT OR IGNORE INTO hg_graph_refs VALUES (?)", (ref,))
        confidence = native._enum_value(correlation.confidence, "low")
        for kind, value in (("types", edge_type), ("reasons", correlation.reasoning),
                            ("confidences", confidence), ("correlation_ids", correlation.id)):
            if kind == "reasons" and not value:
                continue
            _exec(index, "INSERT INTO hg_edge_values VALUES (?,?,?,?,?,?)", (
                source, target, kind, index.key(value), ordinal, native._CONF_RANK.get(value, 99),
            ))
    for ordinal, cluster in enumerate(records("clusters")):
        _exec(index, "INSERT INTO hg_graph_clusters VALUES (?,?)", (ordinal, index.dump({
            "id": cluster.id, "name": cluster.name, "description": cluster.description,
            "common_traits": dict(cluster.common_traits), "size": cluster.size,
        })))
        for position, finding_id in enumerate(cluster.finding_ids):
            finding = _finding_ordinal(index, finding_id)
            if finding is not None:
                _exec(index, "INSERT INTO hg_cluster_members VALUES (?,?,?)", (ordinal, position, finding))
                _exec(index, "INSERT OR IGNORE INTO hg_graph_refs VALUES (?)", (finding,))
    for (ordinal,) in index.rows("SELECT ordinal FROM hg_graph_refs ORDER BY ordinal"):
        finding = _finding(index, ordinal)
        md = native._metadata(finding)
        _exec(index, "INSERT INTO hg_graph_nodes VALUES (?,?)", (ordinal, index.dump({
            "index": ordinal, "category": native._enum_value(finding.category),
            "severity": native.finding_effective_severity(finding), "value_type": finding.value_type or "",
            "risk_score": native.finding_effective_risk_score(finding), "file": finding.evidence.file_url or "",
            "first_party": not md.get("third_party_file"), "confirmed": bool(md.get("confirmed")),
            "noise": native.is_noise(finding),
        })))

    def edge(row: tuple[Any, ...]) -> dict[str, Any]:
        source, target, weight, directed = row
        args = (source, target)
        def values(kind: str) -> list[str]:
            return _strings(index, "SELECT value FROM hg_edge_values WHERE source=? AND target=? AND kind=? "
                            "GROUP BY value ORDER BY value", (*args, kind))
        confidence = index.scalar("SELECT value FROM hg_edge_values WHERE source=? AND target=? "
                                  "AND kind='confidences' ORDER BY rank,value LIMIT 1", args)
        return {"source": source, "target": target, "types": values("types"), "weight": weight,
                "directed": bool(directed), "reasons": values("reasons"), "confidence": _text(confidence),
                "confidences": _strings(index, "SELECT value FROM hg_edge_values WHERE source=? AND target=? "
                                        "AND kind='confidences' GROUP BY rank,value ORDER BY rank,value", args),
                "correlation_ids": _strings(index, "SELECT value FROM hg_edge_values WHERE source=? AND target=? "
                                            "AND kind='correlation_ids' ORDER BY value,ordinal", args)}

    def project_cluster(row: tuple[Any, ...]) -> dict[str, Any]:
        ordinal, payload = row
        result = index.load(payload)
        result["finding_indexes"] = _integers(index, "SELECT finding FROM hg_cluster_members WHERE cluster=? "
                                             "ORDER BY position", (ordinal,))
        return cast(dict[str, Any], result)
    return {
        "nodes": index.array("SELECT payload FROM hg_graph_nodes ORDER BY ordinal", project=lambda row: index.load(row[0])),
        "edges": index.array("SELECT source,target,weight,directed FROM hg_edges ORDER BY first_seen", project=edge),
        "clusters": index.array("SELECT ordinal,payload FROM hg_graph_clusters ORDER BY ordinal", project=project_cluster),
    }


def _common_prefix(left: str, right: str) -> int:
    for length, (a, b) in enumerate(zip(left, right, strict=False)):
        if a != b:
            return length
    return min(len(left), len(right))


def _file_graph(index: HTMLIndex, records: Records) -> dict:
    _schema(index,
        "CREATE TABLE hg_files (url BLOB,digest BLOB,ordinal INTEGER UNIQUE,label BLOB,count INTEGER DEFAULT 0,"
        "party INTEGER DEFAULT 1,severity INTEGER,critical INTEGER DEFAULT 0,high INTEGER DEFAULT 0,"
        "medium INTEGER DEFAULT 0,low INTEGER DEFAULT 0,info INTEGER DEFAULT 0,assets INTEGER DEFAULT 0,"
        "first_asset INTEGER,PRIMARY KEY(url,digest)) WITHOUT ROWID",
        "CREATE TABLE hg_file_assets (file INTEGER,ordinal INTEGER,PRIMARY KEY(file,ordinal)) WITHOUT ROWID",
        "CREATE TABLE hg_file_findings (ordinal INTEGER PRIMARY KEY,file INTEGER)",
        "CREATE INDEX hg_file_finding_order ON hg_file_findings(file,ordinal)",
        "CREATE TABLE hg_file_values (file INTEGER,kind TEXT,value BLOB,PRIMARY KEY(file,kind,value)) WITHOUT ROWID",
        "CREATE TABLE hg_file_provenance (file INTEGER,url BLOB,initiator BLOB,context BLOB,method BLOB,"
        "PRIMARY KEY(file,url,initiator,context,method)) WITHOUT ROWID",
        "CREATE TABLE hg_file_edges (source INTEGER,target INTEGER,weight INTEGER,PRIMARY KEY(source,target)) WITHOUT ROWID",
        "CREATE TABLE hg_file_edge_values (source INTEGER,target INTEGER,kind TEXT,value BLOB,rank INTEGER,"
        "PRIMARY KEY(source,target,kind,value)) WITHOUT ROWID",
        "CREATE INDEX hg_file_edge_confidence ON hg_file_edge_values(source,target,kind,rank,value)",
    )
    for kind in ("assets", "findings"):
        for record in records(kind):
            url = record.url if kind == "assets" else record.evidence.file_url
            digest = record.content_hash if kind == "assets" else record.evidence.file_hash
            if url:
                _exec(index, "INSERT OR IGNORE INTO hg_files(url,digest) VALUES (?,?)",
                      (index.key(url), index.key(digest or "")))
    for ordinal, (url, digest) in enumerate(index.rows("SELECT url,digest FROM hg_files ORDER BY url,digest")):
        file, file_hash = _text(url), _text(digest)
        basename = file.rsplit("/", 1)[-1] or file
        variants = index.scalar("SELECT count(*) FROM hg_files WHERE url=?", (url,))
        label = basename
        if variants > 1:
            previous = index.scalar("SELECT digest FROM hg_files WHERE url=? AND digest<? ORDER BY digest DESC LIMIT 1",
                                    (url, digest))
            following = index.scalar("SELECT digest FROM hg_files WHERE url=? AND digest>? ORDER BY digest LIMIT 1",
                                     (url, digest))
            common = max((_common_prefix(file_hash, _text(other)) for other in (previous, following)
                          if other is not None), default=0)
            token = file_hash[:min(len(file_hash), max(12, common + 1))] if file_hash else "no-hash"
            label = f"{basename} [{token}]"
        _exec(index, "UPDATE hg_files SET ordinal=?,label=? WHERE url=? AND digest=?",
              (ordinal, index.key(label), url, digest))
    for ordinal, asset in enumerate(records("assets")):
        if not asset.url:
            continue
        file = index.scalar("SELECT ordinal FROM hg_files WHERE url=? AND digest=?",
                            (index.key(asset.url), index.key(asset.content_hash or "")))
        _exec(index, "INSERT INTO hg_file_assets VALUES (?,?)", (file, ordinal))
        _exec(index, "UPDATE hg_files SET assets=assets+1,first_asset=coalesce(first_asset,?),party=party AND ? "
              "WHERE ordinal=?", (ordinal, bool(asset.is_first_party), file))
        for kind, value in (("contexts", asset.load_context), ("methods", native._enum_value(asset.load_method))):
            if value:
                _exec(index, "INSERT OR IGNORE INTO hg_file_values VALUES (?,?,?)", (file, kind, index.key(value)))
        for provenance in asset.provenance:
            method = native._enum_value(provenance.method)
            for kind, value in (("contexts", provenance.load_context), ("methods", method)):
                if value:
                    _exec(index, "INSERT OR IGNORE INTO hg_file_values VALUES (?,?,?)", (file, kind, index.key(value)))
            _exec(index, "INSERT OR IGNORE INTO hg_file_provenance VALUES (?,?,?,?,?)", (
                file, index.key(provenance.url), index.key(provenance.initiator),
                index.key(provenance.load_context), index.key(method),
            ))
    for ordinal, finding in enumerate(records("findings")):
        url, digest = chains._file(finding), chains._file_hash(finding)
        if not url:
            continue
        file = index.scalar("SELECT ordinal FROM hg_files WHERE url=? AND digest=?", (index.key(url), index.key(digest)))
        _exec(index, "INSERT INTO hg_file_findings VALUES (?,?)", (ordinal, file))
        md = native._metadata(finding)
        severity = native.finding_effective_severity(finding)
        counts = tuple(int(severity == name) for name in native._SEV_NAMES)
        _exec(index, "UPDATE hg_files SET count=count+1,severity=min(coalesce(severity,99),?),"
              "critical=critical+?,high=high+?,medium=medium+?,low=low+?,info=info+?,"
              "party=CASE WHEN assets=0 AND ? THEN 0 ELSE party END WHERE ordinal=?",
              (native._SEV_RANK.get(severity, 99), *counts, bool(md.get("third_party_file")), file))
        context = md.get("load_context")
        if isinstance(context, str) and context:
            _exec(index, "INSERT OR IGNORE INTO hg_file_values VALUES (?,'contexts',?)", (file, index.key(context)))
    for correlation in records("correlations"):
        source = _finding_ordinal(index, correlation.source_finding_id)
        target = _finding_ordinal(index, correlation.target_finding_id)
        if source is None or target is None:
            continue
        source = index.scalar("SELECT file FROM hg_file_findings WHERE ordinal=?", (source,))
        target = index.scalar("SELECT file FROM hg_file_findings WHERE ordinal=?", (target,))
        if source is None or target is None or source == target:
            continue
        edge_type = native._enum_value(correlation.edge_type)
        proof_key = {"import": "import_source", "runtime": "context", "call_chain": "chain"}.get(edge_type)
        if proof_key is None:
            continue
        proof = (correlation.metadata if isinstance(correlation.metadata, dict) else {}).get(proof_key)
        if isinstance(proof, list):
            proof = " -> ".join(str(part) for part in proof if str(part))
        if not isinstance(proof, str) or not proof.strip():
            continue
        _exec(index, "INSERT INTO hg_file_edges VALUES (?,?,1) ON CONFLICT(source,target) DO UPDATE SET weight=weight+1",
              (source, target))
        confidence = native._enum_value(correlation.confidence, "low")
        for kind, value in (("types", edge_type), ("contexts", proof.strip()),
                            ("reasons", correlation.reasoning), ("confidences", confidence)):
            if kind == "reasons" and not value:
                continue
            _exec(index, "INSERT OR IGNORE INTO hg_file_edge_values VALUES (?,?,?,?,?)", (
                source, target, kind, index.key(value), native._CONF_RANK.get(value, 99),
            ))
    maximum = index.scalar("SELECT max(count) FROM hg_files") or 1

    def node(row: tuple[Any, ...]) -> dict[str, Any]:
        ordinal, url, digest, label, count, party, severity, critical, high, medium, low, info, assets, first = row
        def values(kind: str) -> list[str]:
            return _strings(index, "SELECT value FROM hg_file_values WHERE file=? AND kind=? ORDER BY value", (ordinal, kind))
        contexts, methods = values("contexts"), values("methods")
        highest = native._SEV_NAMES[severity] if severity is not None else None
        return {
            "index": ordinal, "file": _text(url), "file_hash": _text(digest), "label": _text(label),
            "count": count, "category": "file", "severity": highest or "info", "max_severity": highest,
            "severity_counts": dict(zip(native._SEV_NAMES, (critical, high, medium, low, info), strict=True)),
            "risk_score": count / maximum, "confirmed": False, "noise": False, "first_party": bool(party),
            "load_context": contexts[0] if contexts else "", "load_contexts": contexts,
            "load_method": methods[0] if methods else "", "load_methods": methods,
            "provenance": index.array("SELECT url,initiator,context,method FROM hg_file_provenance WHERE file=? "
                                      "ORDER BY url,initiator,context,method", (ordinal,), project=lambda item: {
                                          "url": _text(item[0]), "initiator": _text(item[1]),
                                          "load_context": _text(item[2]), "method": _text(item[3]),
                                      }),
            "asset_index": first if assets == 1 else None,
            "asset_indexes": _integers(index, "SELECT ordinal FROM hg_file_assets WHERE file=? ORDER BY ordinal", (ordinal,)),
            "finding_indexes": _integers(index, "SELECT ordinal FROM hg_file_findings WHERE file=? ORDER BY ordinal", (ordinal,)),
        }

    def edge(row: tuple[Any, ...]) -> dict[str, Any]:
        source, target, weight = row
        def values(kind: str) -> list[str]:
            return _strings(index, "SELECT value FROM hg_file_edge_values WHERE source=? AND target=? AND kind=? "
                            "ORDER BY value", (source, target, kind))
        confidence = index.scalar("SELECT value FROM hg_file_edge_values WHERE source=? AND target=? "
                                  "AND kind='confidences' ORDER BY rank,value LIMIT 1", (source, target))
        return {"source": source, "target": target, "types": values("types"), "weight": weight, "directed": True,
                "contexts": values("contexts"), "reasons": values("reasons"), "confidence": _text(confidence)}
    return {
        "nodes": index.array("SELECT ordinal,url,digest,label,count,party,severity,critical,high,medium,low,info,"
                             "assets,first_asset FROM hg_files ORDER BY ordinal", project=node),
        "edges": index.array("SELECT source,target,weight FROM hg_file_edges ORDER BY source,target", project=edge),
    }


def _runtime_empty(header: Any) -> dict:
    marker = native.runtime_observation_marker(header)
    observation = ({name: marker[name] for name in ("state", "reason_code", "observed_request_count")}
                   if marker is not None else {"state": "unavailable", "reason_code": "runtime_observation_marker_missing",
                                               "observed_request_count": None})
    result: dict[str, Any] = {
        "observation": observation, "declared_only": [], "observed_only": [], "both": [], "not_measured": [],
        "counts": dict.fromkeys(("declared_only", "observed_only", "both", "not_measured"), 0),
    }
    target_hosts = native._runtime_target_hosts(header)
    if target_hosts is not None:
        result["target_hosts"] = target_hosts
    return result


def _static_runtime(index: HTMLIndex, header: Any, records: Records, result: dict) -> dict:
    _schema(index,
        "CREATE TABLE hg_runtime (id INTEGER PRIMARY KEY,method BLOB,host BLOB,path BLOB,identity BLOB,bucket TEXT,"
        "declared INTEGER DEFAULT 0,runtime INTEGER DEFAULT 0,unmeasured INTEGER DEFAULT 0,UNIQUE(method,host,path))",
        "CREATE INDEX hg_runtime_order ON hg_runtime(bucket,identity,id)",
        "CREATE TABLE hg_runtime_indexes (id INTEGER,kind TEXT,ordinal INTEGER,PRIMARY KEY(id,kind,ordinal)) WITHOUT ROWID",
        "CREATE TABLE hg_runtime_targets (id INTEGER,value BLOB,PRIMARY KEY(id,value)) WITHOUT ROWID",
    )
    primary_hosts = native._primary_hosts(header)
    attributed = "target_hosts" in result
    target_origins = native.report_target_origins(header)
    # Row ids record first-seen order, which breaks identity ties exactly like the native stable sort.
    sequence = 0
    for ordinal, finding in enumerate(records("findings")):
        if not native.is_replayable_http_finding(finding):
            continue
        md = native._metadata(finding)
        contract = native.replayable_http_request_contract(finding) or {}
        method = str(contract.get("method") or md.get("method") or "GET").upper()
        value = finding.extracted_value or ""
        try:
            host, path = native.split_runtime_endpoint(value)
        except (TypeError, ValueError):
            parts = native._endpoint_parts(value)
            host, path = parts["host"], parts["path"]
        placements: list[tuple[str, str, list[str]]] = (
            native._runtime_placements(target_origins, finding, value, host, path)
            if attributed else [("" if not host or host in primary_hosts else host, path, [])]
        )
        categories = []
        if native._is_runtime_only(finding):
            categories.append("runtime")
        else:
            categories.append("declared")
            observed = md.get("observed_at_runtime")
            if observed is True:
                categories.append("runtime")
            elif observed is not False:
                categories.append("unmeasured")
        for host, path, target_ids in placements:
            identity = f"{method} {host}{path}" if host else f"{method} {path}"
            keys = index.key(method), index.key(host), index.key(path)
            _exec(index, "INSERT OR IGNORE INTO hg_runtime(id,method,host,path,identity,bucket) VALUES (?,?,?,?,?,'')",
                  (sequence, *keys, index.key(identity)))
            sequence += 1
            group = index.scalar("SELECT id FROM hg_runtime WHERE method=? AND host=? AND path=?", keys)
            for target_id in target_ids:
                _exec(index, "INSERT OR IGNORE INTO hg_runtime_targets VALUES (?,?)", (group, index.key(target_id)))
            for category in categories:
                _exec(index, "INSERT INTO hg_runtime_indexes VALUES (?,?,?)", (group, category, ordinal))
                _exec(index, f"UPDATE hg_runtime SET {category}={category}+1 WHERE id=?", (group,))
    _exec(index, "UPDATE hg_runtime SET bucket=CASE WHEN declared>0 AND runtime>0 THEN 'both' "
          "WHEN runtime>0 THEN 'observed_only' WHEN unmeasured>0 THEN 'not_measured' ELSE 'declared_only' END")

    def project(row: tuple[Any, ...]) -> dict[str, Any]:
        group, method, host, path, identity = row
        def values(kind: str) -> list[int]:
            return _integers(index, "SELECT ordinal FROM hg_runtime_indexes WHERE id=? AND kind=? ORDER BY ordinal", (group, kind))
        item: dict[str, Any] = {"identity": _text(identity), "method": _text(method), "host": _text(host),
                                "path": _text(path)}
        if attributed:
            item["target_ids"] = _strings(index, "SELECT value FROM hg_runtime_targets WHERE id=? ORDER BY value",
                                          (group,))
        item.update({"declared_indexes": values("declared"), "runtime_indexes": values("runtime"),
                     "not_measured_indexes": values("unmeasured")})
        return item
    for bucket in ("declared_only", "observed_only", "both", "not_measured"):
        result[bucket] = index.array("SELECT id,method,host,path,identity FROM hg_runtime WHERE bucket=? "
                                     "ORDER BY identity,id", (bucket,), project=project)
        result["counts"][bucket] = len(result[bucket])
    return result


def _fuzzing(index: HTMLIndex, records: Records) -> dict:
    _schema(index, "CREATE TABLE hg_words (mode TEXT,value BLOB,PRIMARY KEY(mode,value)) WITHOUT ROWID")
    generators = (
        ("endpoints", "_extract_endpoints"), ("paths", "_extract_paths"), ("parameters", "_extract_params"),
        ("domains", "_extract_domains"), ("directories", "_extract_dirs"),
    )
    reporter = WordlistReporter()
    for mode, method in generators:
        extract = getattr(reporter, method)
        for finding in records("findings"):
            for word in extract(SimpleNamespace(findings=(finding,))):
                if not isinstance(word, str):
                    # The native global sort/join also rejects every non-string
                    # word; retain its safe derived TypeError instead of coercing.
                    raise TypeError("wordlist item is not a string")
                for line in word.splitlines():
                    line = line.strip()
                    if line:
                        _exec(index, "INSERT OR IGNORE INTO hg_words VALUES (?,?)", (mode, index.key(line)))
    return {mode: _strings(index, "SELECT value FROM hg_words WHERE mode=? ORDER BY value", (mode,))
            for mode, _method in generators}


def build_graphs(
    index: HTMLIndex, header: Any, *, records: Records, counts: dict[str, int],
) -> dict[str, Any]:
    """Build the native graph sections; inputs and all lazy views stay caller-owned."""
    del counts  # The base source validates counts; section counts derive from its rows.
    errors: list[dict[str, str]] = []
    empty_runtime = _runtime_empty(header)
    runtime = _component(index, "static_runtime", errors,
                         lambda: _static_runtime(index, header, records, _runtime_empty(header)), empty_runtime)
    fuzzing: dict[str, list[str]] = _component(index, "fuzzing", errors, lambda: _fuzzing(index, records),
                        {name: [] for name in ("endpoints", "paths", "parameters", "domains", "directories")})
    graph: dict[str, Any] = _component(index, "correlation_graph", errors, lambda: _correlation_graph(index, records),
                       {"nodes": [], "edges": [], "clusters": []})
    file_graph: dict[str, Any] = _component(index, "file_graph", errors, lambda: _file_graph(index, records), {"nodes": [], "edges": []})
    api_map: Mapping[str, Any] = _component(index, "api_map", errors, lambda: _api_map(index, header, records), {})
    chain_data: list[dict[str, Any]] = _component(index, "chains", errors, lambda: _taint_chains(index, records), [])
    return {"api_map": api_map, "chains": chain_data, "graph": graph, "file_graph": file_graph,
            "static_runtime": runtime, "fuzzing": fuzzing, "derived_errors": errors}


__all__ = ["build_graphs"]
