"""Resolve global member paths across the scripts of one page (F-03 §9.1 item 4).

Classic scripts loaded by one document share its global namespace: ``a.js`` may set
``NX.direct.api.PROVIDER_BASE_URL`` and ``b.js`` request it. A file's analysis resolves the
member paths its own code writes (``rules.location_urls``); a request that reads a global path
the file never writes keeps a placeholder, and the file's member-path summary
(``location_urls.member_path_summary``, carried in its link summary under
``MEMBER_PATH_SUMMARY_KEY``) records the read together with the global paths the file writes.

Before the findings are correlated, this linker merges the summaries of the files of each page
and writes the value another file of the page gives the path into the reader's finding, the way
the location lane re-templates an in-file request: ``extracted_value``, ``request_contract.url``,
``request_reconstruction.url`` and ``url_resolution`` (README §4.2), its absolute URLs (basis
``member_path`` for a constant absolute URL, the pages for a location-composed or relative one)
and ``member_path_resolution`` naming the files and positions of the writes.

Families: the files a document page ran as scripts (their ``load_context``, F02 §13.2). A file
several pages loaded belongs to each page's family, and a read resolves only when it resolves the
same way, or as variants, in every one of them. For a local ``analyze`` every file is in the one
page ``--base-url`` names; without ``--base-url`` files have no page and nothing is linked.

Soundness (F-03 §9.1 items 3 and 5):

* A path one file of the family writes with one value resolves to that value; files writing
  different values make each value a variant (at most 8 writes) with
  ``member_path_last_write_unknown``: which script ran last is not known.
* ``Object.defineProperty``, ``delete``, a compound or update write, more than 8 writes in one
  file, or a ``with`` body that may write the path or an ancestor, in any file of the family:
  the path does not resolve.
* An ancestor that another file assigns an object literal (``member_path_last_write_unknown``)
  or may re-alias (``member_path_not_aliased``): the path resolves, at most ``medium``.
* A file of the family whose summary is incomplete (the 50,000-path budget, the syntax allowance
  or a partial parse) may write anything: nothing it shares a page with resolves, and the
  ``member_path_budget_exhausted`` note says so, as it does for a path with more than 8 writes
  (in one file or across the family) or whose values did not fit the file's summary.

Header, query and body values (``values`` in the summary) resolve the same way: a value read of a
path the other files of every page write with constant values — strings, numbers, booleans,
``null``, arrays and plain objects (no page location, no unresolved operand) — is written into
the request's reconstruction and contract (``request_reconstruction.resolve_request_values``,
source ``member_path``, spelled the way the request writes it) when it is one value, and becomes
the placeholder's candidates when the writes give several (at most 5); each written value adds a
``member_path_resolution`` reference whose ``target`` is the part it went into (``header``,
``query`` or ``body``). Only a string write completes a URL: for a URL read a path any file
writes with another kind of value does not resolve.

Values resolve transitively: a write whose value reads another global path its file never writes
(``window.B = window.A + "-x"``) takes the value the files of the page give that path, at most 8
paths deep; a path read again on the way (a cycle), or one that does not resolve, stays a
placeholder in the value. A read takes what every path on the way resolves to, with all their
assumptions, and its reference lists those paths and their writes (``through``). A request's own
write of a path whose value reads such paths is completed the same way (the summary carries the
value's ``program``). For a URL read every path on the way is a string.

An array or object value resolves only when no file of the page shows a change to it after it
was written: a write of a path below it that is not a member of the object literal itself, a
computed-key write, ``delete``, ``Object.assign``, a method called on it or a path below it
(``P.push(x)``), or a ``with`` statement in any file; it always rests on
``member_path_not_aliased`` (the object may change through another reference to it).

Families, files and findings are visited in sorted order, so the result does not depend on the
order the files were analyzed in, and linking again changes nothing.
"""

from __future__ import annotations

import copy
import dataclasses
import json
from collections.abc import Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

import structlog

from bundleInspector.core.request_urls import (
    ExecutionPage,
    absolutize_findings,
    execution_page_from_json,
)
from bundleInspector.core.url_program import MAX_PROGRAM_NODES, program_node_count
from bundleInspector.rules.location_urls import (
    BASE_URL_END_KEY,
    LANE_COMPONENT,
    LANE_REASONS,
    LOCAL_NAME_KEY,
    MAX_LINK_PROGRAM_CHARS,
    MAX_MEMBER_PATHS,
    MAX_PATH_WRITES,
    MAX_READERS,
    MEMBER_PATH_BASIS,
    MEMBER_PATH_BUDGET_EXHAUSTED,
    MEMBER_PATH_LAST_WRITE_UNKNOWN,
    MEMBER_PATH_NOT_ALIASED,
    MEMBER_PATH_READ_KEY,
    MEMBER_PATH_SUMMARY_KEY,
    MEMBER_PATH_SUMMARY_VERSION,
    LinkedUrl,
    add_analysis_assumptions,
    constant_texts,
    constant_values,
    lane_event,
    refreshed_path_evidence,
    render_linked_url,
    retemplated_confidence,
    without_end_slash,
)
from bundleInspector.rules.request_reconstruction import (
    RequestValue,
    query_from_replaced_url,
    reconcile_url_placeholders,
    resolve_request_values,
)
from bundleInspector.storage.models import Finding, Severity

logger = structlog.get_logger()

RESOLUTION_METADATA_KEY = "member_path_resolution"
# A summary read back from a checkpoint that is not a member-path summary: nothing is linked.
SUMMARY_REJECTED_REASON = "member_path_summary_rejected"
_PHASE = LANE_REASONS[MEMBER_PATH_BUDGET_EXHAUSTED]
_MAX_PATH_KEYS = 64
# The longest placeholder token a value read may name (``{{`` + a member path + ``}}``).
_MAX_TOKEN_CHARS = 4096
_SEVERITIES = frozenset(severity.value for severity in Severity)
_READER_KINDS = frozenset({"fetch", "config", "concat"})
# The kinds of a recorded write (`_MemberTable._link_writes`); a write without one is a string.
_WRITE_KINDS = frozenset({"string", "number", "boolean", "null", "array", "object", "unknown"})
# How many global paths one value may read through, one inside the other.
_MAX_LINK_DEPTH = 8
# A path state that blocks resolution, and the budget it names (None: not a budget).
_STATE_LIMITS: Mapping[str, int | None] = {
    "blocked": None, "overflow": MAX_PATH_WRITES, "unrecorded": MAX_LINK_PROGRAM_CHARS,
}

Path = tuple[str, ...]
Program = dict[str, Any]


# ------------------------------------------------------------------------------- summaries


@dataclass(frozen=True)
class PathWrite:
    """One value a file writes to a global path (its program, as the file compiled it).

    ``kind`` is ``string``, ``number``, ``boolean``, ``null``, ``array``, ``object`` or
    ``unknown`` (variants of several kinds): only a string completes a URL read. ``member``: the
    write is a member of an object literal assigned to an ancestor path.
    """

    asset_url: str
    line: int
    column: int
    program: Program
    canonical: str
    assumptions: frozenset[str]
    kind: str = "string"
    member: bool = False


@dataclass(frozen=True)
class PathFacts:
    """What one file does to one global path (``_MemberTable.link_entries``)."""

    writes: tuple[PathWrite, ...] = ()
    opaque: bool = False
    state: str | None = None
    object_assigned: bool = False
    aliased: bool = False
    # Written through a computed key, `Object.assign`ed or a method called on it: an object or
    # array there may change.
    mutated: bool = False

    @property
    def strings(self) -> bool:
        """Whether every write is a string (the writes a URL read can take)."""
        return all(write.kind == "string" for write in self.writes)


@dataclass(frozen=True)
class PathRead:
    """One position where a request of the file reads a global path."""

    path: Path
    line: int
    column: int
    kind: str


@dataclass(frozen=True)
class ReaderRequest:
    """A request whose URL reads global paths the file never writes."""

    finding_id: str
    value: str
    severity: str
    program: Program
    assumptions: frozenset[str]
    reads: tuple[PathRead, ...]


@dataclass(frozen=True)
class ValueRead:
    """A placeholder of a request's header, query or body value that reads a global path.

    ``program``: the value of a path the reader writes itself, whose reads of global paths it
    never writes are to be completed (with the assumptions the reader's analysis gave it).
    """

    token: str
    path: Path
    program: Program | None = None
    assumptions: frozenset[str] = frozenset()


@dataclass(frozen=True)
class ValueRequest:
    """A request whose header, query or body values read global paths the file never writes."""

    finding_id: str
    value: str
    reads: tuple[ValueRead, ...]


@dataclass(frozen=True)
class MemberPathSummary:
    """The validated member-path summary of one analyzed file."""

    file_url: str
    file_hash: str
    pages: tuple[ExecutionPage, ...]
    paths: Mapping[Path, PathFacts]
    with_writes: tuple[Path, ...]
    requests: tuple[ReaderRequest, ...]
    definitions: Mapping[Path, tuple[str, ...]]
    truncated: bool
    values: tuple[ValueRequest, ...] = ()

    @property
    def key(self) -> tuple[str, str]:
        return self.file_url, self.file_hash


def _string(value: object, what: str) -> str:
    if not isinstance(value, str):
        raise ValueError(f"malformed {what}")
    return value


def _position(value: object) -> int:
    if type(value) is not int or value < 0:
        raise ValueError("malformed position")
    return value


def _path(value: object) -> Path:
    if (
        not isinstance(value, list) or not value or len(value) > _MAX_PATH_KEYS
        or not all(isinstance(key, str) and key for key in value)
    ):
        raise ValueError("malformed member path")
    return tuple(value)


def _program(value: object) -> Program:
    if not isinstance(value, dict) or program_node_count(value, MAX_PROGRAM_NODES) is None:
        raise ValueError("malformed URL program")
    return value


def _assumptions(value: object) -> frozenset[str]:
    if value is None:
        return frozenset()
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        raise ValueError("malformed analysis assumptions")
    return frozenset(value)


def _flag(data: Mapping[str, Any], key: str) -> bool:
    value = data.get(key, False)
    if type(value) is not bool:
        raise ValueError(f"malformed {key} flag")
    return value


def _facts(data: object, asset_url: str) -> tuple[Path, PathFacts]:
    if not isinstance(data, dict):
        raise ValueError("malformed path entry")
    path = _path(data.get("path"))
    writes: list[PathWrite] = []
    raw_writes = data.get("writes", [])
    if not isinstance(raw_writes, list):
        raise ValueError("malformed writes")
    for item in raw_writes:
        if not isinstance(item, dict):
            raise ValueError("malformed write")
        program = _program(item.get("program"))
        kind = item.get("kind", "string")
        if kind not in _WRITE_KINDS:
            raise ValueError("malformed write kind")
        writes.append(PathWrite(
            asset_url, _position(item.get("line")), _position(item.get("column")), program,
            json.dumps(program, sort_keys=True), _assumptions(item.get("analysis_assumptions")),
            str(kind), _flag(item, "member"),
        ))
    state = data.get("state")
    if state is not None and state not in _STATE_LIMITS:
        raise ValueError("malformed path state")
    return path, PathFacts(
        writes=tuple(writes),
        opaque=_flag(data, "opaque"),
        state=state,
        object_assigned=_flag(data, "object"),
        aliased=_flag(data, "aliased"),
        mutated=_flag(data, "mutated"),
    )


def _request(data: object) -> ReaderRequest:
    if not isinstance(data, dict):
        raise ValueError("malformed read")
    severity = data.get("severity")
    if severity not in _SEVERITIES:
        raise ValueError("malformed severity")
    raw_reads = data.get("readers")
    if not isinstance(raw_reads, list) or not raw_reads:
        raise ValueError("malformed readers")
    reads = []
    for item in raw_reads:
        if not isinstance(item, dict) or item.get("kind") not in _READER_KINDS:
            raise ValueError("malformed reader")
        reads.append(PathRead(
            _path(item.get("path")), _position(item.get("line")), _position(item.get("column")),
            str(item["kind"]),
        ))
    return ReaderRequest(
        finding_id=_string(data.get("finding_id"), "finding id"),
        value=_string(data.get("value"), "request value"),
        severity=str(severity),
        program=_program(data.get("program")),
        assumptions=_assumptions(data.get("analysis_assumptions")),
        reads=tuple(sorted(set(reads), key=lambda read: (read.path, read.line, read.column, read.kind))),
    )


def _value_request(data: object) -> ValueRequest:
    if not isinstance(data, dict):
        raise ValueError("malformed value read")
    raw_reads = data.get("reads")
    if not isinstance(raw_reads, list) or not raw_reads:
        raise ValueError("malformed value reads")
    reads: dict[str, ValueRead] = {}
    for item in raw_reads:
        if not isinstance(item, dict):
            raise ValueError("malformed value read")
        token = _string(item.get("token"), "placeholder token")
        if (
            len(token) > _MAX_TOKEN_CHARS or not token.startswith("{{") or not token.endswith("}}")
            or token in reads
        ):
            raise ValueError("malformed placeholder token")
        program = _program(item["program"]) if "program" in item else None
        reads[token] = ValueRead(
            token, _path(item.get("path")), program, _assumptions(item.get("analysis_assumptions")),
        )
    return ValueRequest(
        finding_id=_string(data.get("finding_id"), "finding id"),
        value=_string(data.get("value"), "request value"),
        reads=tuple(reads[token] for token in sorted(reads)),
    )


def parse_member_path_summary(data: object) -> MemberPathSummary | None:
    """The member-path summary of one file's link summary; None when it carries none.

    ``ValueError`` for a summary that is not one (a damaged checkpoint): the caller links nothing
    rather than miss the writes of a file it cannot read.
    """
    if not isinstance(data, dict):
        raise ValueError("malformed link summary")
    member = data.get(MEMBER_PATH_SUMMARY_KEY)
    if member is None:
        return None
    if not isinstance(member, dict) or member.get("version") != MEMBER_PATH_SUMMARY_VERSION:
        raise ValueError("unsupported member-path summary")
    file_url = _string(data.get("file_url"), "file URL")
    file_hash = _string(data.get("file_hash"), "file hash")
    raw_pages = member.get("pages")
    if not isinstance(raw_pages, list):
        raise ValueError("malformed pages")
    pages = tuple(execution_page_from_json(page) for page in raw_pages)
    paths: dict[Path, PathFacts] = {}
    for entry in member.get("paths") or []:
        path, facts = _facts(entry, file_url)
        paths[path] = facts
    with_writes = tuple(_path(item) for item in member.get("with_writes") or [])
    requests = tuple(_request(item) for item in member.get("reads") or [])
    values = tuple(_value_request(item) for item in member.get("values") or [])
    definitions: dict[Path, list[str]] = {}
    for item in member.get("definitions") or []:
        if not isinstance(item, dict):
            raise ValueError("malformed definition")
        definitions.setdefault(_path(item.get("path")), []).append(
            _string(item.get("finding_id"), "definition finding id"),
        )
    return MemberPathSummary(
        file_url=file_url,
        file_hash=file_hash,
        pages=pages,
        paths=paths,
        with_writes=with_writes,
        requests=tuple(sorted(requests, key=lambda request: request.finding_id)),
        definitions={path: tuple(sorted(set(ids))) for path, ids in definitions.items()},
        truncated=_flag(member, "truncated"),
        values=tuple(sorted(values, key=lambda request: request.finding_id)),
    )


# ------------------------------------------------------------------------------- planning


@dataclass(frozen=True)
class MemberPathRewrite:
    """What linking changes in one reader finding.

    ``linked`` (with ``severity``, ``assumptions``, ``references``, ``read_exprs`` and
    ``foreign_names``, the names in it that are variables of other files) is the request's new
    URL, None when only its header, query or body values resolve; ``values`` maps
    each value placeholder token to the values (`RequestValue`) its read takes, with the
    assumptions and the reference (``target`` filled in when applied) of each.
    """

    finding_id: str
    before: str
    severity: str | None
    linked: LinkedUrl | None
    assumptions: frozenset[str]
    references: tuple[dict[str, Any], ...]
    read_exprs: frozenset[str]
    pages: tuple[ExecutionPage, ...]
    foreign_names: frozenset[str] = frozenset()
    values: Mapping[str, tuple[RequestValue, ...]] = field(default_factory=dict)
    value_assumptions: Mapping[str, frozenset[str]] = field(default_factory=dict)
    value_references: Mapping[str, dict[str, Any]] = field(default_factory=dict)


@dataclass(frozen=True)
class MemberPathPlan:
    rewrites: Mapping[str, MemberPathRewrite]
    # Cross-asset readers to list on definition findings, by finding id.
    readers: Mapping[str, tuple[dict[str, Any], ...]]
    events: tuple[dict[str, Any], ...]


@dataclass(frozen=True)
class _Resolved:
    writes: tuple[PathWrite, ...]
    assumptions: frozenset[str]
    definers: tuple[MemberPathSummary, ...]


class _Blocked(Exception):
    """A path that does not resolve; ``limit`` names the budget it exceeded, if any."""

    def __init__(self, limit: int | None = None) -> None:
        super().__init__(limit)
        self.limit = limit


def page_families(summaries: Iterable[MemberPathSummary]) -> dict[str, tuple[MemberPathSummary, ...]]:
    """The files of each page (by page URL), each family in sorted order."""
    families: dict[str, dict[tuple[str, str], MemberPathSummary]] = {}
    for summary in sorted(summaries, key=lambda item: item.key):
        for page in summary.pages:
            families.setdefault(page.page_url, {}).setdefault(summary.key, summary)
    return {page_url: tuple(members.values()) for page_url, members in sorted(families.items())}


def _runs(path: Path, size: int) -> Iterator[Path]:
    for start in range(len(path) - size + 1):
        yield path[start:start + size]


def _resolve_in_family(
    members: Sequence[MemberPathSummary], reader: MemberPathSummary, path: Path, *, typed: bool,
) -> _Resolved:
    """The writes of ``path`` the other files of one page make, or ``_Blocked``.

    ``typed``: the read is a header, query or body value, which number and boolean writes resolve
    too; a URL read (``typed`` False) does not resolve where a file writes one.
    """
    assumptions: set[str] = set()
    writes: list[PathWrite] = []
    definers: list[MemberPathSummary] = []
    for member in members:
        if member.truncated:
            raise _Blocked(MAX_MEMBER_PATHS)
        for size in range(1, len(path) + 1):
            facts = member.paths.get(path[:size])
            if facts is not None and facts.state is not None:
                raise _Blocked(_STATE_LIMITS[facts.state])
        if any(written in set(_runs(path, len(written))) for written in member.with_writes):
            raise _Blocked()
        own = member.paths.get(path)
        defines = own is not None and (bool(own.writes) or own.opaque)
        if defines and member.key == reader.key:
            # The reader's own writes resolve in-file; a read it kept is not one of them.
            raise _Blocked()
        if own is not None and (own.opaque or (not typed and not own.strings)):
            raise _Blocked()
        if defines and own is not None:
            definers.append(member)
            writes.extend(own.writes)
        for size in range(1, len(path)):
            facts = member.paths.get(path[:size])
            if facts is None:
                continue
            if facts.aliased:
                assumptions.add(MEMBER_PATH_NOT_ALIASED)
            if facts.object_assigned and not defines:
                # Another script may replace the object after the path was written.
                assumptions.add(MEMBER_PATH_LAST_WRITE_UNKNOWN)
    if not writes:
        raise _Blocked()
    return _Resolved(tuple(writes), frozenset(assumptions), tuple(definers))


_OutcomeKey = tuple[tuple[str, str], str, Path, bool]


def _cached_resolution(
    outcomes: dict[_OutcomeKey, _Resolved | _Blocked],
    members: Sequence[MemberPathSummary],
    reader: MemberPathSummary,
    page_url: str,
    path: Path,
    *,
    typed: bool = False,
) -> _Resolved:
    """:func:`_resolve_in_family`, remembered per (reader, page, path, kind of read)."""
    outcome = outcomes.get((reader.key, page_url, path, typed))
    if outcome is None:
        try:
            outcome = _resolve_in_family(members, reader, path, typed=typed)
        except _Blocked as blocked:
            outcome = blocked
        outcomes[reader.key, page_url, path, typed] = outcome
    if isinstance(outcome, _Blocked):
        # A fresh exception: re-raising the remembered one would grow its traceback each time.
        raise _Blocked(outcome.limit)
    return outcome


def _merge(results: Sequence[_Resolved]) -> _Resolved:
    writes: dict[tuple[str, int, int, str], PathWrite] = {}
    definers: dict[tuple[str, str], MemberPathSummary] = {}
    assumptions: set[str] = set()
    for result in results:
        assumptions |= result.assumptions
        for write in result.writes:
            writes.setdefault((write.asset_url, write.line, write.column, write.canonical), write)
        for definer in result.definers:
            definers.setdefault(definer.key, definer)
    return _Resolved(
        tuple(writes[key] for key in sorted(writes)),
        frozenset(assumptions),
        tuple(definers[key] for key in sorted(definers)),
    )


def _value(path: Path, writes: Sequence[PathWrite]) -> tuple[Program, frozenset[str]]:
    """The program a read of ``path`` takes, and the assumptions it rests on."""
    distinct: dict[str, PathWrite] = {}
    assumptions: set[str] = set()
    for write in writes:
        distinct.setdefault(write.canonical, write)
        assumptions |= write.assumptions
    values = list(distinct.values())
    result = copy.deepcopy(values[-1].program)
    if len(values) == 1:
        return result, frozenset(assumptions)
    token = ".".join(path)
    # Every distinct value is a variant: which script wrote the path last is not known.
    for write in reversed(values[:-1]):
        test = {
            "op": "placeholder", "token": "", "reason": MEMBER_PATH_LAST_WRITE_UNKNOWN,
            "expr": f"last write of {token} is in {write.asset_url} at {write.line}:{write.column}",
        }
        result = {"op": "cond", "test": test, "then": copy.deepcopy(write.program), "else": result}
    return result, frozenset(assumptions | {MEMBER_PATH_LAST_WRITE_UNKNOWN})


def _placeholders(program: Any) -> Iterator[dict[str, Any]]:
    """The placeholder nodes of a program."""
    pending: list[Any] = [program]
    while pending:
        node = pending.pop()
        if isinstance(node, list):
            pending.extend(node)
        elif isinstance(node, dict):
            if node.get("op") == "placeholder":
                yield node
            else:
                pending.extend(node.values())


def _distinct_names(program: Program, values: Mapping[Path, Program]) -> tuple[dict[Path, Program], frozenset[str]]:
    """``values`` ready to be put into ``program``, and the names of other files' variables in them.

    A placeholder named after a variable of the file that wrote the value (``LOCAL_NAME_KEY``)
    keeps its name only while no other part of the composed text uses it: ``id`` here and ``id``
    there are two values. The one put in is numbered instead.
    """
    taken = {node["token"] for node in _placeholders(program) if node.get("token")}
    result: dict[Path, Program] = {}
    foreign: set[str] = set()
    for path in sorted(values):
        value = copy.deepcopy(values[path])
        names: set[str] = set()
        for node in _placeholders(value):
            if node.get(LOCAL_NAME_KEY) and node.get("token") in taken:
                node["token"] = ""
            elif node.get(LOCAL_NAME_KEY):
                names.add(node["token"])
        result[path] = value
        taken |= names
        foreign |= names
    return result, frozenset(foreign - {""})


def _without_marks(node: Any) -> Any:
    """A program without the marks of a link summary."""
    if isinstance(node, list):
        return [_without_marks(item) for item in node]
    if not isinstance(node, dict):
        return node
    return {key: _without_marks(item) for key, item in node.items() if key != LOCAL_NAME_KEY}


def _substituted(node: Any, values: Mapping[Path, Program], exprs: dict[Path, str]) -> Any:
    """``node`` with each tagged read replaced by its value (an unresolved read loses its tag)."""
    if isinstance(node, list):
        return [_substituted(item, values, exprs) for item in node]
    if not isinstance(node, dict):
        return node
    tagged = node.get(MEMBER_PATH_READ_KEY)
    if node.get("op") == "placeholder" and isinstance(tagged, list):
        path = tuple(tagged)
        if path in values:
            expr = node.get("expr")
            if isinstance(expr, str):
                exprs.setdefault(path, expr)
            value = copy.deepcopy(values[path])
            return (without_end_slash(value) or value) if node.get(BASE_URL_END_KEY) else value
        return {key: item for key, item in node.items() if key not in (MEMBER_PATH_READ_KEY, BASE_URL_END_KEY)}
    return {key: _substituted(item, values, exprs) for key, item in node.items()}


def _tagged_paths(program: Any) -> set[Path]:
    """The global paths a program reads that its file never writes (``MEMBER_PATH_READ_KEY``)."""
    found: set[Path] = set()
    pending: list[Any] = [program]
    while pending:
        node = pending.pop()
        if isinstance(node, list):
            pending.extend(node)
        elif isinstance(node, dict):
            tagged = node.get(MEMBER_PATH_READ_KEY)
            if node.get("op") == "placeholder" and isinstance(tagged, list):
                if tagged and all(isinstance(key, str) and key for key in tagged):
                    found.add(tuple(tagged))
                continue
            pending.extend(node.values())
    return found


def _structured(program: Any) -> bool:
    """Whether a program builds an array or object value."""
    pending: list[Any] = [program]
    while pending:
        node = pending.pop()
        if isinstance(node, list):
            pending.extend(node)
        elif isinstance(node, dict):
            if node.get("op") in {"array", "object"}:
                return True
            pending.extend(node.values())
    return False


def _family_changes(members: Sequence[MemberPathSummary], path: Path) -> bool:
    """Whether a file of the family may change the object or array at ``path`` after its write."""
    size = len(path)
    for member in members:
        if member.with_writes:
            return True
        for other, facts in member.paths.items():
            if other[:size] != path:
                continue
            if facts.mutated or facts.state is not None:
                return True
            if len(other) > size and (facts.opaque or any(not write.member for write in facts.writes)):
                return True
    return False


@dataclass(frozen=True)
class _Expanded:
    """A path's value with the global paths it reads resolved (``through``: those paths)."""

    program: Program
    assumptions: frozenset[str]
    resolved: _Resolved
    through: tuple[tuple[Path, _Resolved], ...]
    # Budgets the paths read through exceeded (they stay placeholders).
    limits: frozenset[int]


class _Expander:
    """Resolve the global paths one reader file reads, following values that read other paths.

    Resolutions, expansions and object checks are remembered for the reader; a path whose value
    is followed is resolved as the file that wrote that value reads it (its own writes resolve
    in-file), in the reader's pages.
    """

    def __init__(self, families: Mapping[str, tuple[MemberPathSummary, ...]], reader: MemberPathSummary) -> None:
        self.families = families
        self.page_urls = sorted({page.page_url for page in reader.pages})
        self.outcomes: dict[_OutcomeKey, _Resolved | _Blocked] = {}
        # Keyed by how deep the read is too: a path reached near the depth limit may keep a read
        # placeholder that a shallower read of the same path resolves.
        self.expansions: dict[tuple[tuple[str, str], Path, bool, int], _Expanded | _Blocked] = {}
        self.structures: dict[Path, bool] = {}

    def resolve(self, reader: MemberPathSummary, path: Path, *, typed: bool) -> _Resolved:
        merged = _merge([
            _cached_resolution(self.outcomes, self.families[page_url], reader, page_url, path, typed=typed)
            for page_url in self.page_urls
        ])
        if len(merged.writes) > MAX_PATH_WRITES:
            raise _Blocked(MAX_PATH_WRITES)
        return merged

    def structure_blocked(self, path: Path) -> bool:
        known = self.structures.get(path)
        if known is None:
            known = any(_family_changes(self.families[page_url], path) for page_url in self.page_urls)
            self.structures[path] = known
        return known

    def expand(
        self, reader: MemberPathSummary, path: Path, *, typed: bool, stack: tuple[Path, ...] = (),
    ) -> _Expanded:
        """The value ``reader``'s read of ``path`` takes, or ``_Blocked``."""
        key = (reader.key, path, typed, len(stack))
        known = self.expansions.get(key)
        if isinstance(known, _Blocked):
            raise _Blocked(known.limit)
        if known is not None:
            return known
        if path in stack or len(stack) >= _MAX_LINK_DEPTH:
            # A cycle, or too deep: the read stays a placeholder.
            raise _Blocked()
        try:
            result = self._expand(reader, path, typed, (*stack, path))
        except _Blocked as blocked:
            self.expansions[key] = blocked
            raise _Blocked(blocked.limit) from None
        self.expansions[key] = result
        return result

    def _expand(self, reader: MemberPathSummary, path: Path, typed: bool, stack: tuple[Path, ...]) -> _Expanded:
        merged = self.resolve(reader, path, typed=typed)
        writes: list[PathWrite] = []
        assumptions = set(merged.assumptions)
        through: dict[Path, _Resolved] = {}
        limits: set[int] = set()
        for write in merged.writes:
            writer = next((member for member in merged.definers if member.file_url == write.asset_url), None)
            if writer is None or not _tagged_paths(write.program):
                writes.append(write)
                continue
            program, inner, inner_through, inner_limits = self.substitute(
                writer, write.program, typed=typed, stack=stack,
            )
            for inner_path, resolved in inner_through.items():
                through.setdefault(inner_path, resolved)
            limits |= inner_limits
            writes.append(dataclasses.replace(
                write, program=program, canonical=json.dumps(program, sort_keys=True),
                assumptions=write.assumptions | inner,
            ))
        program, value_assumptions = _value(path, writes)
        assumptions |= value_assumptions
        if _structured(program):
            if self.structure_blocked(path):
                raise _Blocked()
            assumptions.add(MEMBER_PATH_NOT_ALIASED)
        return _Expanded(
            program, frozenset(assumptions), merged, tuple(sorted(through.items())), frozenset(limits),
        )

    def substitute(
        self, reader: MemberPathSummary, program: Program, *, typed: bool, stack: tuple[Path, ...],
    ) -> tuple[Program, frozenset[str], dict[Path, _Resolved], frozenset[int]]:
        """``program`` (read by ``reader``) with the global paths it reads replaced by their values.

        A path that does not resolve stays a placeholder; so does every path when the result
        would exceed ``MAX_PROGRAM_NODES``. Returns the program, the assumptions of the values
        put in, the paths read through (with their writes) and the budgets exceeded.
        """
        values: dict[Path, Program] = {}
        assumptions: set[str] = set()
        through: dict[Path, _Resolved] = {}
        limits: set[int] = set()
        for inner in sorted(_tagged_paths(program)):
            try:
                expanded = self.expand(reader, inner, typed=typed, stack=stack)
            except _Blocked as blocked:
                if blocked.limit is not None:
                    limits.add(blocked.limit)
                continue
            values[inner] = expanded.program
            assumptions |= expanded.assumptions
            limits |= expanded.limits
            through.setdefault(inner, expanded.resolved)
            for inner_path, resolved in expanded.through:
                through.setdefault(inner_path, resolved)
        result = _substituted(program, _distinct_names(program, values)[0], {})
        if program_node_count(result, MAX_PROGRAM_NODES) is None:
            return _substituted(program, {}, {}), frozenset(), {}, frozenset(limits)
        return result, frozenset(assumptions), through, frozenset(limits)


def _event(reason: str, *, limit: int, count: int) -> dict[str, Any]:
    event = lane_event(reason, limit=limit)
    event["affected_count"] = count
    return event


def plan_member_path_links(summaries: Iterable[object]) -> MemberPathPlan:
    """The rewrite of every reader finding whose member-path reads resolve, from summaries alone.

    ``summaries`` are the files' link summaries (``ModuleExportSummaries.to_state()``): the
    member-path summary of each is read from ``MEMBER_PATH_SUMMARY_KEY``.
    """
    parsed: list[MemberPathSummary] = []
    rejected = 0
    for data in summaries:
        try:
            summary = parse_member_path_summary(data)
        except ValueError:
            rejected += 1
            continue
        if summary is not None:
            parsed.append(summary)
    if rejected:
        return MemberPathPlan({}, {}, ({
            "component": LANE_COMPONENT, "phase": _PHASE, "reason": SUMMARY_REJECTED_REASON,
            "partial_results": True, "coverage_preserved": True, "affected_count": rejected,
        },))
    families = page_families(parsed)
    rewrites: dict[str, MemberPathRewrite] = {}
    readers: dict[str, set[tuple[str, int, int, str]]] = {}
    over_budget: dict[int, int] = {}
    events: list[dict[str, Any]] = []
    for reader in sorted(parsed, key=lambda item: item.key):
        page_urls = sorted({page.page_url for page in reader.pages})
        if not page_urls or not (reader.requests or reader.values):
            continue
        # One reader's requests often read the same paths: each is resolved once per page.
        expander = _Expander(families, reader)
        for request in reader.requests:
            values: dict[Path, Program] = {}
            resolved_paths: dict[Path, _Resolved] = {}
            expanded_paths: dict[Path, _Expanded] = {}
            assumptions: set[str] = set(request.assumptions)
            exceeded: set[int] = set()
            for path in sorted({read.path for read in request.reads}):
                try:
                    expanded = expander.expand(reader, path, typed=False)
                except _Blocked as blocked:
                    if blocked.limit is not None:
                        exceeded.add(blocked.limit)
                    continue
                exceeded |= expanded.limits
                values[path] = expanded.program
                resolved_paths[path] = expanded.resolved
                expanded_paths[path] = expanded
                assumptions |= expanded.assumptions
            for limit in exceeded:
                over_budget[limit] = over_budget.get(limit, 0) + 1
            if not values:
                continue
            exprs: dict[Path, str] = {}
            named, foreign_names = _distinct_names(request.program, values)
            program = _without_marks(_substituted(request.program, named, exprs))
            if program_node_count(program, MAX_PROGRAM_NODES) is None:
                continue
            confidence = "medium" if assumptions else "high"
            first = resolved_paths[min(resolved_paths)].writes[0]
            linked = render_linked_url(
                program, confidence=confidence,
                basis_location={"asset_url": first.asset_url, "line": first.line, "column": first.column},
            )
            if linked is None:
                continue
            for event in linked.events:
                if event not in events:
                    events.append(event)
            references = tuple(
                _reference(
                    path, resolved_paths[path], exprs.get(path, ".".join(path)),
                    assumptions=expanded_paths[path].assumptions, through=expanded_paths[path].through,
                )
                for path in sorted(resolved_paths)
            )
            rewrites[request.finding_id] = MemberPathRewrite(
                finding_id=request.finding_id,
                before=request.value,
                severity=request.severity,
                linked=linked,
                assumptions=frozenset(assumptions),
                references=references,
                read_exprs=frozenset(exprs.values()),
                foreign_names=foreign_names,
                pages=reader.pages,
            )
            for path, merged in resolved_paths.items():
                positions = [read for read in request.reads if read.path == path]
                for definer in merged.definers:
                    for finding_id in definer.definitions.get(path, ()):
                        rows = readers.setdefault(finding_id, set())
                        rows.update((reader.file_url, read.line, read.column, read.kind) for read in positions)
        for value_request in reader.values:
            texts: dict[str, tuple[RequestValue, ...]] = {}
            token_assumptions: dict[str, frozenset[str]] = {}
            token_references: dict[str, dict[str, Any]] = {}
            exceeded = set()
            for value_read in value_request.reads:
                found = _value_read(expander, reader, value_read)
                if isinstance(found, _Blocked):
                    if found.limit is not None:
                        exceeded.add(found.limit)
                    continue
                program, read_assumptions, merged, through, limits, strings_only = found
                exceeded |= limits
                strings: tuple[RequestValue, ...] | None = (
                    constant_texts(program) if strings_only else constant_values(program)
                )
                if not strings:
                    # A value that depends on the page location or on an operand it cannot read.
                    continue
                texts[value_read.token] = strings
                token_assumptions[value_read.token] = read_assumptions
                token_references[value_read.token] = _reference(
                    value_read.path, merged, value_read.token[2:-2], target="",
                    assumptions=read_assumptions, through=through,
                )
            for limit in exceeded:
                over_budget[limit] = over_budget.get(limit, 0) + 1
            if not texts:
                continue
            existing = rewrites.get(value_request.finding_id)
            if existing is not None and existing.before != value_request.value:
                continue
            if existing is None:
                existing = MemberPathRewrite(
                    finding_id=value_request.finding_id, before=value_request.value, severity=None,
                    linked=None, assumptions=frozenset(), references=(), read_exprs=frozenset(),
                    pages=reader.pages,
                )
            rewrites[value_request.finding_id] = dataclasses.replace(
                existing, values=texts, value_assumptions=token_assumptions,
                value_references=token_references,
            )
    for limit, count in sorted(over_budget.items(), reverse=True):
        events.append(_event(MEMBER_PATH_BUDGET_EXHAUSTED, limit=limit, count=count))
    return MemberPathPlan(
        rewrites,
        {
            finding_id: tuple(
                {"asset_url": asset_url, "line": line, "column": column, "kind": kind}
                for asset_url, line, column, kind in sorted(rows)
            )
            for finding_id, rows in sorted(readers.items())
        },
        tuple(events),
    )


def _value_read(
    expander: _Expander, reader: MemberPathSummary, value_read: ValueRead,
) -> tuple[Program, frozenset[str], _Resolved, tuple[tuple[Path, _Resolved], ...], frozenset[int], bool] | _Blocked:
    """What one value read takes: (program, assumptions, writes, paths read through, budgets
    exceeded, whether every write is a string), or the ``_Blocked`` that stops it.

    A read of a path other files write takes their values; a read whose own file writes the path
    (``program``) takes that value with the paths it reads completed (its ``writes`` are those
    paths' writes).
    """
    try:
        if value_read.program is None:
            expanded = expander.expand(reader, value_read.path, typed=True)
            return (
                expanded.program, expanded.assumptions, expanded.resolved, expanded.through,
                expanded.limits, all(write.kind == "string" for write in expanded.resolved.writes),
            )
        program, assumptions, through, limits = expander.substitute(
            reader, value_read.program, typed=True, stack=(value_read.path,),
        )
    except _Blocked as blocked:
        return blocked
    if not through:
        return _Blocked(min(limits) if limits else None)
    added = set(assumptions | value_read.assumptions)
    if _structured(program):
        if expander.structure_blocked(value_read.path):
            return _Blocked()
        added.add(MEMBER_PATH_NOT_ALIASED)
    ordered = tuple(sorted(through.items()))
    merged = _merge([resolved for _, resolved in ordered])
    return program, frozenset(added), merged, ordered, limits, False


def _reference(
    path: Path, resolved: _Resolved, expr: str, *, target: str = "url",
    assumptions: frozenset[str] = frozenset(), through: Sequence[tuple[Path, _Resolved]] = (),
) -> dict[str, Any]:
    """A ``member_path_resolution`` reference: the writes a read took (and ``through``: the
    global paths their values read, each with its writes)."""
    first = resolved.writes[0]
    noted = set(resolved.assumptions) | assumptions
    for write in resolved.writes:
        noted |= write.assumptions
    if len({write.canonical for write in resolved.writes}) > 1:
        noted.add(MEMBER_PATH_LAST_WRITE_UNKNOWN)
    reference: dict[str, Any] = {
        "basis": MEMBER_PATH_BASIS,
        "expr": expr,
        "path": list(path),
        "target": target,
        "location": {"asset_url": first.asset_url, "line": first.line, "column": first.column},
        "confidence": "medium" if noted else "high",
        "writes": [
            {"asset_url": write.asset_url, "line": write.line, "column": write.column}
            for write in resolved.writes
        ],
    }
    if through:
        reference["through"] = [
            {
                "path": list(inner),
                "writes": [
                    {"asset_url": write.asset_url, "line": write.line, "column": write.column}
                    for write in inner_resolved.writes
                ],
            }
            for inner, inner_resolved in through
        ]
    if noted:
        reference["analysis_assumptions"] = sorted(noted)
    return reference


# ---------------------------------------------------------------------------------- applying


class MemberPathApplier:
    """Writes planned rewrites (and cross-asset readers) into findings, in place.

    A finding whose request text changed since its file was summarized (another linker rewrote
    it) or that was already linked is unchanged.
    """

    def __init__(self, plan: MemberPathPlan) -> None:
        self.plan = plan
        self.linked = 0
        self._detector: Any = None

    def __call__(self, finding: Finding) -> bool:
        changed = False
        rewrite = self.plan.rewrites.get(finding.id)
        if rewrite is not None and self._applicable(finding, rewrite):
            if rewrite.linked is not None:
                if self._detector is None:
                    from bundleInspector.rules.detectors.endpoints import EndpointDetector

                    self._detector = EndpointDetector()
                _apply(finding, rewrite, rewrite.linked, self._detector)
                changed = True
            if rewrite.values and _apply_values(finding, rewrite):
                changed = True
            if changed:
                self.linked += 1
        readers = self.plan.readers.get(finding.id)
        if readers and _add_readers(finding, readers):
            changed = True
        return changed

    @staticmethod
    def _applicable(finding: Finding, rewrite: MemberPathRewrite) -> bool:
        return (
            finding.extracted_value == rewrite.before
            and RESOLUTION_METADATA_KEY not in finding.metadata
        )


def _apply(finding: Finding, rewrite: MemberPathRewrite, linked: LinkedUrl, detector: Any) -> None:
    from bundleInspector.reporter.redaction import sanitize_finding_copy

    old = finding.extracted_value
    new = linked.value
    metadata = copy.deepcopy(finding.metadata)
    resolution = copy.deepcopy(linked.resolution)
    metadata["url_resolution"] = resolution
    contract = metadata.get("request_contract")
    if isinstance(contract, dict) and "url" in contract:
        contract["url"] = new
    assumptions = sorted(rewrite.assumptions)
    reconstruction = metadata.get("request_reconstruction")
    if isinstance(reconstruction, dict) and "url" in reconstruction:
        replaced_url = reconstruction["url"]
        reconstruction["url"] = copy.deepcopy(resolution)
        query_from_replaced_url(metadata, replaced_url, rewrite.read_exprs)
        reconcile_url_placeholders(metadata, replaced_url, rewrite.foreign_names)
        if assumptions:
            known = reconstruction.get("analysis_assumptions")
            known_list = [item for item in known if isinstance(item, str)] if isinstance(known, list) else []
            reconstruction["analysis_assumptions"] = sorted(set(known_list) | set(assumptions))
        levels = reconstruction.get("confidence")
        if isinstance(levels, dict) and "url" in levels:
            levels["url"] = linked.level(assumed=bool(assumptions))
    if assumptions:
        known = metadata.get("analysis_assumptions")
        known_list = [item for item in known if isinstance(item, str)] if isinstance(known, list) else []
        metadata["analysis_assumptions"] = sorted(set(known_list) | set(assumptions))
    references = [copy.deepcopy(reference) for reference in rewrite.references]
    metadata[RESOLUTION_METADATA_KEY] = {
        "basis": MEMBER_PATH_BASIS,
        "confidence": (
            "medium" if any(reference["confidence"] == "medium" for reference in references) else "high"
        ),
        "references": references,
    }
    evidence = refreshed_path_evidence(
        finding, metadata, new, Severity(rewrite.severity or finding.severity.value), detector,
    )
    finding.tags = evidence["tags"]
    finding.severity = evidence["severity"]
    finding.confidence = retemplated_confidence(
        finding.confidence, unresolved=linked.unresolved, assumptions=bool(assumptions),
    )
    finding.extracted_value = new
    finding.title = finding.title.replace(old, new)
    finding.description = finding.description.replace(old, new)
    finding.metadata = evidence["metadata"]
    # The resolved text crosses the same credential-safe boundary as text found in the file.
    sanitized = sanitize_finding_copy(finding)
    finding.extracted_value = sanitized.extracted_value
    finding.title = sanitized.title
    finding.description = sanitized.description
    finding.metadata = sanitized.metadata
    if linked.resolution.get("resolution") in ("location", "page_relative"):
        # The URL depends on the page: its absolute URLs are those of the reader's pages.
        absolutize_findings([finding], rewrite.pages)


def _apply_values(finding: Finding, rewrite: MemberPathRewrite) -> bool:
    """Write resolved header, query and body values into a request finding; whether it changed.

    Runs after the URL rewrite, if any. Each written value adds its assumptions and one
    ``member_path_resolution`` reference per request part it went into; values listed as
    candidates add neither.
    """
    from bundleInspector.reporter.redaction import sanitize_finding_copy

    metadata = copy.deepcopy(finding.metadata)
    fill = resolve_request_values(metadata, rewrite.values)
    if not fill.changed:
        return False
    used: set[str] = set()
    references: list[dict[str, Any]] = []
    for token, parts in fill.filled.items():
        used |= rewrite.value_assumptions.get(token, frozenset())
        base = rewrite.value_references.get(token)
        if base is None:
            continue
        for part in parts:
            reference = copy.deepcopy(base)
            reference["target"] = part
            references.append(reference)
    add_analysis_assumptions(metadata, used)
    if references:
        current = metadata.get(RESOLUTION_METADATA_KEY)
        listed = current.get("references") if isinstance(current, dict) else None
        combined = [item for item in listed if isinstance(item, dict)] if isinstance(listed, list) else []
        combined.extend(references)
        metadata[RESOLUTION_METADATA_KEY] = {
            "basis": MEMBER_PATH_BASIS,
            "confidence": (
                "medium" if any(reference.get("confidence") == "medium" for reference in combined) else "high"
            ),
            "references": combined,
        }
    finding.metadata = metadata
    # A value from another file crosses the same credential-safe boundary as text in the file.
    finding.metadata = sanitize_finding_copy(finding).metadata
    return True


def _add_readers(finding: Finding, readers: Sequence[dict[str, Any]]) -> bool:
    """List cross-asset readers on a definition finding (at most ``MAX_READERS`` in all)."""
    current = finding.metadata.get("readers")
    listed = [item for item in current if isinstance(item, dict)] if isinstance(current, list) else []
    combined = listed + [dict(reader) for reader in readers if reader not in listed]
    kept = combined[:MAX_READERS]
    truncated = len(combined) > MAX_READERS
    if kept == current and (not truncated or finding.metadata.get("readers_truncated") is True):
        return False
    finding.metadata["readers"] = kept
    if truncated:
        finding.metadata["readers_truncated"] = True
    return True


def link_member_paths(
    findings: list[Finding], summaries: Iterable[object],
) -> tuple[int, list[dict[str, Any]]]:
    """Resolve the member-path reads of in-memory findings in place: (findings linked, events).

    A finding counts as linked when its URL or any header, query or body value changed.
    """
    plan = plan_member_path_links(summaries)
    if not plan.rewrites and not plan.readers:
        return 0, list(plan.events)
    applier = MemberPathApplier(plan)
    for finding in findings:
        applier(finding)
    if applier.linked:
        logger.info("member_paths_linked", count=applier.linked)
    return applier.linked, list(plan.events)
