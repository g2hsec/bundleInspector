"""FIX-P (R1-22, R2-04): correlation stays near-linear in the number of findings.

Every finding of an asset carries the asset's file-level tables (call graph, scoped calls,
scope parents, import bindings, ...). The correlator used to rebuild those tables once per
scope / pair / symbol and, for journal-backed findings, to re-decode complete records on
every attribute read. These tests pin (1) exact equivalence of the memoized tables with the
original merge semantics, including malformed metadata, (2) the lazy sort key, (3) identical
journal and in-memory results on the production shapes, and (4) load-independent operation
counts plus generous wall-clock ceilings for one large asset (R1-22), many small findings in
one file (R2-04) and many files.
"""

from __future__ import annotations

import json
import random
import time
from collections import defaultdict

import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from bundleInspector.correlator import graph as graph_module
from bundleInspector.correlator.graph import Correlator
from bundleInspector.correlator.journal import correlate_journal
from bundleInspector.storage import analysis_finding_journal as journal_module
from bundleInspector.storage.models import Category, Confidence, Evidence, Finding, Severity

_CEILING_SECONDS = 30.0
_MEMORY_CEILING_SECONDS = 4.0

# --- reference implementations: the merge semantics before memoization (verbatim) ---------


def _reference_imports(findings, key):
    imports = set()
    for finding in findings:
        for source in finding.metadata.get(key, []):
            if isinstance(source, str) and source.strip():
                imports.add(source.strip())
    return imports


def _reference_call_graph(findings):
    merged = defaultdict(set)
    for finding in findings:
        raw_graph = finding.metadata.get("call_graph", {})
        if not isinstance(raw_graph, dict):
            continue
        for source_scope, targets in raw_graph.items():
            if not isinstance(source_scope, str):
                continue
            for target in targets or []:
                if isinstance(target, str) and target:
                    merged[source_scope].add(target)
    return {scope: sorted(targets) for scope, targets in merged.items()}


def _reference_import_bindings(findings):
    bindings = []
    seen = set()
    for finding in findings:
        raw_bindings = [
            *finding.metadata.get("import_bindings", []),
            *finding.metadata.get("re_export_bindings", []),
        ]
        for binding in raw_bindings:
            if not isinstance(binding, dict):
                continue
            source = str(binding.get("source") or "").strip()
            local = str(binding.get("local") or "").strip()
            imported = str(binding.get("imported") or "").strip()
            kind = str(binding.get("kind") or "").strip()
            scope = str(binding.get("scope") or "global").strip() or "global"
            is_dynamic = bool(binding.get("is_dynamic"))
            is_reexport = bool(binding.get("is_reexport"))
            is_reexport_all = bool(binding.get("is_reexport_all"))
            is_commonjs_reexport = bool(binding.get("is_commonjs_reexport"))
            key = (source, local, imported, kind, scope, is_dynamic, is_reexport,
                   is_reexport_all, is_commonjs_reexport)
            if not source or not local or key in seen:
                continue
            seen.add(key)
            bindings.append({
                "source": source, "local": local, "imported": imported, "kind": kind,
                "scope": scope, "is_dynamic": is_dynamic, "is_reexport": is_reexport,
                "is_reexport_all": is_reexport_all, "is_commonjs_reexport": is_commonjs_reexport,
            })
    return bindings


def _reference_scoped_table(findings, key):
    merged = defaultdict(set)
    for finding in findings:
        raw = finding.metadata.get(key, {})
        if not isinstance(raw, dict):
            continue
        for name, values in raw.items():
            if not isinstance(name, str):
                continue
            for value in values or []:
                if isinstance(value, str) and value:
                    merged[name].add(value)
    return {name: sorted(values) for name, values in merged.items()}


def _reference_default_object_exports(findings):
    exports = set()
    for finding in findings:
        raw_members = finding.metadata.get("default_object_exports", [])
        if not isinstance(raw_members, list):
            continue
        for member in raw_members:
            if isinstance(member, str) and member:
                exports.add(member)
    return exports


def _reference_named_object_exports(findings):
    exports = defaultdict(set)
    for finding in findings:
        raw_members = finding.metadata.get("named_object_exports", {})
        if not isinstance(raw_members, dict):
            continue
        for export_name, members in raw_members.items():
            if not isinstance(export_name, str):
                continue
            for member in members or []:
                if isinstance(member, str) and member:
                    exports[export_name].add(member)
    return exports


def _reference_scope_parents(findings):
    merged = {}
    for finding in findings:
        raw_scope_parents = finding.metadata.get("scope_parents", {})
        if not isinstance(raw_scope_parents, dict):
            continue
        for scope, parents in raw_scope_parents.items():
            if not isinstance(scope, str):
                continue
            normalized = [parent for parent in (parents or []) if isinstance(parent, str) and parent]
            if not normalized:
                continue
            existing = merged.get(scope)
            if existing is None or len(normalized) < len(existing):
                merged[scope] = normalized
    return merged


_COLLECTORS = (
    ("_collect_imports", lambda findings: _reference_imports(findings, "imports")),
    ("_collect_dynamic_imports", lambda findings: _reference_imports(findings, "dynamic_imports")),
    ("_collect_call_graph", _reference_call_graph),
    ("_collect_import_bindings", _reference_import_bindings),
    ("_collect_scoped_calls", lambda findings: _reference_scoped_table(findings, "scoped_calls")),
    ("_collect_export_scopes", lambda findings: _reference_scoped_table(findings, "export_scopes")),
    ("_collect_default_object_exports", _reference_default_object_exports),
    ("_collect_named_object_exports", _reference_named_object_exports),
    ("_collect_scope_parents", _reference_scope_parents),
)


def _finding(finding_id, file_url, metadata, *, line=1, file_hash=None, category=Category.ENDPOINT,
             value_type="api_endpoint", extracted="/api/x", title="t", tags=()):
    return Finding(
        id=finding_id,
        rule_id="fixp-rule",
        category=category,
        severity=Severity.MEDIUM,
        confidence=Confidence.MEDIUM,
        title=title,
        extracted_value=extracted,
        value_type=value_type,
        evidence=Evidence(file_url=file_url, file_hash=file_hash or f"h:{file_url}", line=line),
        tags=list(tags),
        metadata=metadata,
    )


def _merge_inputs():
    shared_graph = {"function:a": ["function:b", "", 7], "function:b": ["function:a"], 3: ["x"]}
    shared_parents = {"function:b": ["function:a", "global"], "function:c": ["global"]}
    shorter_parents = {"function:b": ["global"], "function:c": ["function:x", "global"]}
    bindings = [
        {"source": " ./api ", "local": "load", "imported": "load", "kind": "named"},
        {"source": "./api", "local": "load", "imported": "load", "kind": "named"},
        {"source": "", "local": "skip"},
        "not-a-binding",
        {"source": "./x", "local": "x", "scope": "", "is_dynamic": 1},
    ]
    metadata_variants = [
        {"imports": ["./api", " ./api ", "", 5], "call_graph": shared_graph,
         "scope_parents": shared_parents, "import_bindings": bindings,
         "scoped_calls": {"function:a": ["load", None, ""]},
         "export_scopes": {"load": ["function:load"], 9: ["x"]},
         "default_object_exports": ["get", "", 3], "named_object_exports": {"api": ["get", "put"]}},
        {"imports": "abc", "dynamic_imports": ("./lazy",), "call_graph": shared_graph,
         "scope_parents": shorter_parents, "import_bindings": bindings,
         "re_export_bindings": [{"source": "./re", "local": "r", "is_reexport": True}],
         "default_object_exports": ("not", "a", "list"), "named_object_exports": [],
         "scoped_calls": "not-a-dict"},
        {"imports": {"./dict-key": 1}, "call_graph": [], "scope_parents": shared_parents,
         "export_scopes": {"load": ["function:other", "function:load"]}},
        {},
    ]
    findings = [
        _finding(f"m{index}", "file:///src/a.js", metadata)
        for index, metadata in enumerate(metadata_variants)
    ]
    # Consecutive and non-consecutive repeats of the same objects, as asset rows carry them.
    findings += [_finding("m-repeat-0", "file:///src/a.js", metadata_variants[0]),
                 _finding("m-repeat-1", "file:///src/a.js", metadata_variants[0]),
                 _finding("m-repeat-2", "file:///src/a.js", metadata_variants[1]),
                 _finding("m-repeat-3", "file:///src/a.js", metadata_variants[0])]
    return findings


@pytest.mark.parametrize("memoized", [False, True])
def test_memoized_collectors_match_reference_merge_semantics(memoized):
    correlator = Correlator()
    findings = _merge_inputs()
    rng = random.Random(4)
    orders = [findings, findings[::-1]] + [rng.sample(findings, len(findings)) for _ in range(6)]
    correlator._correlation_cache = {} if memoized else None
    try:
        for order in orders:
            for prefix in (order, order[:3], order[2:], []):
                for name, reference in _COLLECTORS:
                    first = getattr(correlator, name)(prefix)
                    assert first == reference(prefix), (name, [f.id for f in prefix])
                    second = getattr(correlator, name)(list(prefix))
                    assert second == first
                    if memoized:
                        assert second is first
    finally:
        correlator._correlation_cache = None


@pytest.mark.parametrize("memoized", [False, True])
@pytest.mark.parametrize(
    ("name", "metadata"),
    [
        ("_collect_imports", {"imports": None}),
        ("_collect_dynamic_imports", {"dynamic_imports": 5}),
        ("_collect_import_bindings", {"re_export_bindings": None}),
        ("_collect_call_graph", {"call_graph": {"function:a": 5}}),
        ("_collect_scoped_calls", {"scoped_calls": {"function:a": True}}),
        ("_collect_export_scopes", {"export_scopes": {"x": 1.5}}),
        ("_collect_named_object_exports", {"named_object_exports": {"x": 2}}),
        ("_collect_scope_parents", {"scope_parents": {"x": 3}}),
    ],
)
def test_malformed_metadata_fails_like_the_reference_and_is_not_cached(name, metadata, memoized):
    correlator = Correlator()
    findings = [_finding("ok", "file:///a.js", {}), _finding("bad", "file:///a.js", metadata)]
    reference = dict(_COLLECTORS)[name]
    with pytest.raises(TypeError):
        reference(findings)
    correlator._correlation_cache = {} if memoized else None
    try:
        for _ in range(2):
            with pytest.raises(TypeError):
                getattr(correlator, name)(findings)
        if memoized:
            assert correlator._correlation_cache == {}
    finally:
        correlator._correlation_cache = None


def _eager_sort_key(finding):
    """The sort key before FIX-P: metadata serialized eagerly."""
    key = list(Correlator._finding_sort_key(finding))
    key[13] = json.dumps(finding.metadata or {}, sort_keys=True, separators=(",", ":"), default=str)
    return tuple(key)


def test_lazy_sort_key_orders_exactly_like_the_eager_json_key():
    rng = random.Random(9)
    findings = []
    for index in range(160):
        findings.append(_finding(
            f"id-{rng.randrange(4)}-{index}",
            f"file:///src/{rng.choice('ab')}.js",
            {"tie": rng.choice([1, 2, "2", None, [1, 2], {"z": 1, "a": rng.randrange(3)}]),
             "big": rng.choice(["x" * 10, "y"])},
            line=rng.randrange(3),
            extracted=rng.choice(["/a", "/b"]),
            title=rng.choice(["same", "other"]),
            tags=rng.sample(["t1", "t2", "t3"], rng.randrange(3)),
        ))
    lazy = sorted(findings, key=Correlator._finding_sort_key)
    eager = sorted(findings, key=_eager_sort_key)
    assert [finding.id for finding in lazy] == [finding.id for finding in eager]
    for left in findings[:40]:
        for right in findings[:40]:
            lazy_left, lazy_right = Correlator._finding_sort_key(left), Correlator._finding_sort_key(right)
            eager_left, eager_right = _eager_sort_key(left), _eager_sort_key(right)
            assert (lazy_left < lazy_right) == (eager_left < eager_right)
            assert (lazy_left > lazy_right) == (eager_left > eager_right)
            assert (lazy_left == lazy_right) == (eager_left == eager_right)


def test_sort_key_serializes_metadata_only_for_ties_on_earlier_components():
    huge = {"call_graph": {f"function:{index}": ["function:x"] for index in range(2000)}}
    left = _finding("a", "file:///a.js", huge, line=1)
    right = _finding("b", "file:///a.js", huge, line=2)
    left_key, right_key = Correlator._finding_sort_key(left), Correlator._finding_sort_key(right)
    assert left_key < right_key
    assert left_key[13]._text is None and right_key[13]._text is None
    tie = _finding("c", "file:///a.js", {**huge, "extra": 1}, line=1)
    tie_key = Correlator._finding_sort_key(tie)
    assert (left_key < tie_key) == (_eager_sort_key(left) < _eager_sort_key(tie))
    assert (left_key > tie_key) == (_eager_sort_key(left) > _eager_sort_key(tie))
    assert left_key[13]._text is not None and tie_key[13]._text is not None
    assert hash(left_key[13]) == hash(left_key[13].text)


# --- production shapes ------------------------------------------------------------------------


def _large_asset_rows(rows: int, scopes: int) -> list[Finding]:
    """R1-22 shape: one large bundle; every row repeats the bundle's file-level tables."""
    names = [f"function:f{index}" for index in range(scopes)]
    tables = {
        "imports": ["./dep.js"],
        "import_bindings": [
            {"source": "./dep.js", "local": "helper", "imported": "helper", "kind": "named",
             "scope": "global"},
        ],
        "call_graph": {name: [names[(index + 1) % scopes], names[(index * 7) % scopes]]
                       for index, name in enumerate(names)},
        "scoped_calls": {name: ["helper", f"local{index}"] for index, name in enumerate(names)},
        "scope_parents": {name: ["global"] for name in names},
        "exports": ["main"],
        "export_scopes": {"main": ["function:f0"]},
    }
    big = [
        _finding(f"big-{index:04d}", "file:///bundle/utils.js",
                 {**tables, "enclosing_scope": names[(index * 37) % scopes]},
                 line=index * 10 + 1, extracted=f"/api/big/{index}",
                 category=Category.SECRET if index % 3 == 0 else Category.ENDPOINT,
                 value_type="potential_secret" if index % 3 == 0 else "api_endpoint")
        for index in range(rows)
    ]
    dep_tables = {"exports": ["helper"], "export_scopes": {"helper": ["function:helper"]},
                  "call_graph": {"function:helper": ["function:inner"]}}
    dep = [
        _finding(f"dep-{index}", "file:///bundle/dep.js",
                 {**dep_tables, "enclosing_scope": "function:inner" if index else "function:helper"},
                 line=index + 1, extracted=f"/api/dep/{index}")
        for index in range(6)
    ]
    return big + dep


def _role_check_rows(functions: int) -> list[Finding]:
    """R2-04 shape: one finding per role / flag check, three per function, all in one file."""
    names = [f"function:r{index}" for index in range(functions)]
    tables = {
        "imports": ["launchdarkly-js-client-sdk"],
        "import_bindings": [{"source": "launchdarkly-js-client-sdk", "local": "ldClient",
                             "imported": "default", "kind": "default", "scope": "global"}],
        "scoped_calls": {name: ["ldClient.variation", "e.permissions.includes"] for name in names},
        "call_graph": {name: [names[(index + 1) % functions]] for index, name in enumerate(names)},
        "scope_parents": {name: ["global"] for name in names},
    }
    rows = []
    for index, name in enumerate(names):
        for kind, value_type in enumerate(("client_role_check", "feature_flag", "flag_sdk")):
            rows.append(_finding(
                f"role-{index:04d}-{kind}", "file:///site/role.js",
                {**tables, "enclosing_scope": name},
                line=index + 1, extracted=f"perm:{index}:{kind}", value_type=value_type,
                category=Category.FLAG,
            ))
    return rows


def _many_file_rows(files: int) -> list[Finding]:
    """Many modules, each importing and calling the next one (two findings per file)."""
    rows = []
    for index in range(files):
        url = f"file:///app/m{index:03d}.js"
        tables: dict[str, object] = {
            "exports": [f"step{index}"],
            "export_scopes": {f"step{index}": [f"function:step{index}"]},
        }
        if index + 1 < files:
            source = f"./m{index + 1:03d}.js"
            tables.update({
                "imports": [source],
                "import_bindings": [{"source": source, "local": f"step{index + 1}",
                                     "imported": f"step{index + 1}", "kind": "named",
                                     "scope": "global"}],
                "scoped_calls": {f"function:step{index}": [f"step{index + 1}"]},
            })
        for offset in range(2):
            rows.append(_finding(
                f"file-{index:03d}-{offset}", url,
                {**tables, "enclosing_scope": f"function:step{index}"},
                line=offset + 1, extracted=f"/api/chain/{index}/{offset}",
            ))
    return rows


def _journal(tmp_path, rows, name):
    journal = journal_module.AnalysisFindingJournal(
        tmp_path / name, job_id=f"fixp-{name}", cipher=AESGCM(b"f" * 32),
    )
    return journal_module.JournalFindings(journal, journal.append(rows))


def _signature(graph, rows):
    return (
        [edge.model_dump(mode="json", exclude={"id"}) for edge in graph.edges],
        [cluster.model_dump(mode="json") for cluster in graph.clusters],
        json.dumps(graph.telemetry, sort_keys=True),
        [(row.id, row.cluster_id, row.correlation_ids) for row in rows],
    )


def _first_difference(actual, expected):
    """Where two correlation signatures first differ, for the message of a failed comparison."""
    for part, mine, other in zip(("edge", "cluster", "telemetry", "row"), actual, expected, strict=True):
        if mine == other:
            continue
        if isinstance(mine, str):
            return f"{part}: {mine} != {other}"
        index = next(
            (index for index, pair in enumerate(zip(mine, other, strict=False)) if pair[0] != pair[1]),
            min(len(mine), len(other)),
        )
        return (
            f"{part} {index} of {len(mine)} and {len(other)}:"
            f" {mine[index:index + 1]} != {other[index:index + 1]}"
        )
    return "none"


def _counted_journal_correlation(monkeypatch, source):
    counts = {"decode": 0, "rebuild": 0, "pages": 0}
    decode, rebuild = journal_module._decode_record, journal_module._rebuild_record
    authenticate = source.journal._authenticated_records

    def counted_decode(plaintext, decoder_type, values):
        counts["decode"] += 1
        return decode(plaintext, decoder_type, values)

    def counted_rebuild(row):
        counts["rebuild"] += 1
        return rebuild(row)

    def counted_pages(block):
        counts["pages"] += 1
        return authenticate(block)

    with monkeypatch.context() as patch:
        patch.setattr(journal_module, "_decode_record", counted_decode)
        patch.setattr(journal_module, "_rebuild_record", counted_rebuild)
        patch.setattr(source.journal, "_authenticated_records", counted_pages)
        started = time.perf_counter()
        graph, correlated = correlate_journal(Correlator(), source)
        seconds = time.perf_counter() - started
    return graph, list(correlated), counts, seconds


@pytest.mark.parametrize(
    ("shape", "build", "size"),
    [
        ("large_asset", _large_asset_rows, (48, 1500)),
        ("role_checks", _role_check_rows, (100,)),
        ("many_files", _many_file_rows, (120,)),
    ],
)
def test_journal_correlation_is_near_linear_and_identical_to_memory(
    tmp_path, monkeypatch, shape, build, size,
):
    rows = build(*size)
    expected_graph = Correlator().correlate(rows)
    expected = _signature(expected_graph, rows)
    source = _journal(tmp_path, rows, shape)
    graph, correlated, counts, seconds = _counted_journal_correlation(monkeypatch, source)
    findings = len(rows)
    pages = len(source.blocks)
    actual = _signature(graph, correlated)
    difference = _first_difference(actual, expected)
    measured = (
        f"{shape}: {findings} findings, {pages} pages, {counts}, {seconds:.2f} s, first difference: {difference}"
    )
    # A plain comparison of the signatures would print megabytes and hide the counters.
    assert difference == "none" and actual == expected, measured
    # Each record is decoded from its page about once while sorting/correlating and once
    # more when the correlated generation is published; never once per scope or pair.
    # Measured before FIX-P (same shapes): large_asset 54 rows 2,897 decodes / 166 page
    # authentications / 90 s; role_checks 300 rows 158,132 decodes / 283 s; many_files
    # 240 rows 7,894 decodes. After: 2n + 1 decodes, <= 6 pages, 1-3 s.
    assert counts["decode"] <= 2 * findings + 20, measured
    assert counts["pages"] <= 4 * pages + 4, measured
    assert counts["rebuild"] <= 64 * findings, measured
    # A ceiling well below the pre-fix time of the first two shapes and an order of
    # magnitude above the post-fix time, so ordinary machine load cannot trip it.
    assert seconds < _CEILING_SECONDS, measured


def test_a_failed_comparison_names_the_first_difference():
    expected = ([1, 2, 3], ["c"], "{}", [("a", None, [])])
    assert _first_difference(expected, expected) == "none"
    assert _first_difference(([1, 9, 3], ["c"], "{}", []), expected) == "edge 1 of 3 and 3: [9] != [2]"
    assert _first_difference(([1, 2, 3], [], "{}", []), expected) == "cluster 0 of 0 and 1: [] != ['c']"
    assert _first_difference(([1, 2, 3], ["c"], "x", []), expected) == "telemetry: x != {}"


def test_operation_counts_grow_linearly_with_the_number_of_findings(tmp_path, monkeypatch):
    measured = []
    for functions in (60, 120):
        rows = _role_check_rows(functions)
        source = _journal(tmp_path, rows, f"double-{functions}")
        _graph, _correlated, counts, _seconds = _counted_journal_correlation(monkeypatch, source)
        measured.append(counts)
    small, large = measured
    # Doubling the findings (and the scopes) at most ~doubles the work; the removed
    # scope x finding re-reads grew four-fold per doubling.
    assert large["decode"] <= 2 * small["decode"] + 8
    assert large["rebuild"] <= 2.5 * small["rebuild"] + 64


def test_in_memory_tables_are_merged_once_per_finding_set(monkeypatch):
    rows = _role_check_rows(150)
    calls = defaultdict(int)
    for name in ("_merge_scoped_calls", "_merge_scope_parents", "_merge_import_bindings"):
        original = getattr(Correlator, name)

        def counted(findings, _original=original, _name=name):
            calls[_name] += 1
            return _original(findings)

        monkeypatch.setattr(Correlator, name, staticmethod(counted))
    started = time.perf_counter()
    Correlator().correlate(rows)
    # Before FIX-P this in-memory run took 8.2 s (every scope re-merged every row's tables);
    # after it takes about 0.1 s.
    assert time.perf_counter() - started < _MEMORY_CEILING_SECONDS
    # One file, one version: the file and asset sequences are the same finding sequence.
    assert dict(calls) == {"_merge_scoped_calls": 1, "_merge_scope_parents": 1,
                           "_merge_import_bindings": 1}


def test_finding_set_memo_never_aliases_distinct_sequences(monkeypatch):
    real_id = id
    monkeypatch.setattr(
        graph_module, "id", lambda value: 1 if isinstance(value, list) else real_id(value),
        raising=False,
    )
    correlator = Correlator()
    correlator._correlation_cache = {}
    try:
        first = [_finding("one", "file:///a.js", {"scoped_calls": {"function:a": ["x"]}})]
        second = [_finding("two", "file:///b.js", {"scoped_calls": {"function:b": ["y"]}})]
        assert correlator._collect_scoped_calls(first) == {"function:a": ["x"]}
        assert correlator._collect_scoped_calls(second) == {"function:b": ["y"]}
        assert correlator._scope_groups(first) == {"global": first}
        assert correlator._asset_member_findings(first + second, "h:file:///b.js") == second
    finally:
        correlator._correlation_cache = None
