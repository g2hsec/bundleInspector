"""Scan targets: the input contract of a multi-target scan and the rollups of a saved report.

A *target* is the unit a multi-target scan collects and analyzes independently (F-01). By default
it is an origin: every URL of one origin is an entry URL of the same target, so scanning
``https://a.test/`` and ``https://a.test/admin`` together is one target, exactly as one job.

This module owns three things:

* the input parser -- positional URLs and a targets file (text/TSV, YAML or JSON, or stdin)
  become an ordered :class:`TargetPlan` with deterministic keys and ids;
* the identity rules -- URL normalization, ``label:`` / ``origin:`` / ``url:`` keys,
  ``"t-" + sha256(key)[:12]`` ids and ``host[:port]`` labels;
* the rollups -- :class:`TargetRollups` / :func:`target_rollups`, the single aggregation every
  consumer (console summary, both dashboard builders) uses for a report that carries targets.

Attribution is produced by :mod:`bundleInspector.core.report_merge` when the per-target sub-job
reports are merged; nothing here or in the orchestrator stamps targets during a run.
"""

from __future__ import annotations

import hashlib
import json
import sys
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import IO, Any, Literal
from urllib.parse import urlsplit, urlunsplit

from bundleInspector.config import CredentialSet, origin_key
from bundleInspector.core.completeness_semantics import COVERAGE_LOSS, coverage_class
from bundleInspector.core.cookie_import import (
    ImportedCookie,
    cookies_for_host,
    flatten_cookies,
    import_cookie_records,
)
from bundleInspector.core.safe_http import normalized_origin
from bundleInspector.core.triage import (
    finding_effective_risk_tier,
    finding_effective_severity,
    finding_is_noise,
)
from bundleInspector.core.url_utils import page_host_key
from bundleInspector.storage.models import Category, Finding, JSAsset, Report, ScanTarget

UNATTRIBUTED = "__unattributed__"
Scope = tuple[str, str]

TargetMode = Literal["origin", "url", "single"]
TARGET_MODES: tuple[TargetMode, ...] = ("origin", "url", "single")
TargetStatus = Literal["complete", "partial", "failed", "blocked", "skipped"]

# Input validation of a targets file, not detection limits (F01 §7.3 rule 6).
MAX_TARGETS_FILE_BYTES = 16 * 1024 * 1024
MAX_TARGETS_LINE_BYTES = 8 * 1024
# Above this many targets the run and the dashboard get large; the run still proceeds (§7.3).
TARGET_COUNT_WARNING = 1000
# `ScanTarget.final_urls` is bounded by the model.
MAX_FINAL_URLS = 16
# Status reason of a target whose entry is not an http(s) URL with a host.
BLOCKED_URL_INVALID = "url_invalid"
_MAX_LABEL_CHARS = 200
_MAX_GROUP_CHARS = 200
_TARGET_ITEM_KEYS = frozenset({"label", "group", "urls", "url", "auth"})
_AUTH_KEYS = frozenset({"headers", "cookies", "cookies_file", "bearer_token", "basic_auth"})
_TEXT_SUFFIXES = frozenset({".txt", ".tsv", ".list"})
_STRUCTURED_SUFFIXES = {".json": "json", ".yml": "yaml", ".yaml": "yaml"}


class TargetInputError(ValueError):
    """A targets file or target option that cannot be used as given."""


# =============================================================================
# Identity
# =============================================================================

def target_id(key: str) -> str:
    """Derive a target's id from its key: ``"t-" + sha256(key)[:12]``.

    Deterministic, so a resumed run and a run over the same input name the same target; the width
    matches `ScanTarget.id`'s pinned ``^t-[0-9a-f]{12}$``.
    """
    return "t-" + hashlib.sha256(key.encode("utf-8")).hexdigest()[:12]


def normalize_target_url(url: str) -> str | None:
    """Normalize one entry URL, or ``None`` when it is not an http(s) URL with a host.

    Scheme and host are lowercased (the host IDNA-encoded), the scheme's default port is dropped,
    the fragment is removed and an empty path becomes ``/``; path, query and user information are
    kept as given. Duplicates are judged on this form (F01 §7.3 rule 1).
    """
    if not isinstance(url, str):
        return None
    text = url.strip()
    origin = normalized_origin(text)
    if origin is None:
        return None
    try:
        parsed = urlsplit(text)
    except ValueError:
        return None
    userinfo = parsed.netloc.rpartition("@")[0] if "@" in parsed.netloc else ""
    scheme, host, port = origin
    netloc = f"[{host}]" if ":" in host else host
    if port != (443 if scheme == "https" else 80):
        netloc = f"{netloc}:{port}"
    if userinfo:
        netloc = f"{userinfo}@{netloc}"
    return urlunsplit((scheme, netloc, parsed.path or "/", parsed.query, ""))


def target_origin(url: str) -> str:
    """``scheme://host[:port]`` of an entry URL (default port omitted, IPv6 bracketed)."""
    origin = normalized_origin(url)
    if origin is None:
        return ""
    scheme, host, port = origin
    netloc = f"[{host}]" if ":" in host else host
    if port != (443 if scheme == "https" else 80):
        netloc = f"{netloc}:{port}"
    return f"{scheme}://{netloc}"


# =============================================================================
# Input rows
# =============================================================================

@dataclass(frozen=True)
class TargetAuth:
    """Credentials a targets file binds to one target (structured formats only).

    ``credentials`` holds the explicit headers, cookies and token; ``cookie_records`` the records
    of its ``cookies_file``, attributed per entry host exactly like ``--cookies-file``.
    """

    credentials: CredentialSet
    cookie_records: tuple[ImportedCookie, ...] = ()

    def for_host(self, host: str) -> CredentialSet:
        """The credential set for one entry host; explicit cookies win over the jar's.

        A record without a host (a bare ``Cookie:`` header in the file) records no site of its
        own, but the file is bound to this target, so it applies to every entry host; a record
        the jar attributes to this host wins over it.
        """
        cookies = flatten_cookies(record for record in self.cookie_records if not record.domain)
        cookies.update(cookies_for_host(self.cookie_records, host))
        cookies.update(self.credentials.cookies)
        return CredentialSet(
            cookies=cookies,
            headers=dict(self.credentials.headers),
            bearer_token=self.credentials.bearer_token,
            basic_auth=self.credentials.basic_auth,
        )


@dataclass(frozen=True)
class TargetRow:
    """One URL of the input, with the label, group and credentials given for it."""

    url: str
    label: str | None = None
    group: str | None = None
    auth: TargetAuth | None = None
    source: str = "argument"


def _bounded_text(value: Any, name: str, source: str, limit: int) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str):
        raise TargetInputError(f"{source}: {name} must be a string")
    text = value.strip()
    if any(ord(character) < 32 or ord(character) == 127 for character in text):
        raise TargetInputError(f"{source}: {name} contains a control character")
    if len(text) > limit:
        raise TargetInputError(f"{source}: {name} is longer than {limit} characters")
    return text or None


def _check_line_lengths(text: str, source: str) -> None:
    for number, line in enumerate(text.splitlines(), 1):
        if len(line.encode("utf-8", errors="surrogatepass")) > MAX_TARGETS_LINE_BYTES:
            raise TargetInputError(
                f"{source}:{number}: line is longer than {MAX_TARGETS_LINE_BYTES} bytes"
            )


def parse_targets_text(text: str, *, source: str = "targets") -> list[TargetRow]:
    """Parse the text/TSV format: ``URL[<TAB>label[<TAB>group]]`` per line.

    Blank lines and lines starting with ``#`` are ignored; an empty label or group column means
    "not given". Credentials cannot be written in this format (use YAML or JSON).
    """
    _check_line_lengths(text, source)
    rows: list[TargetRow] = []
    for number, raw_line in enumerate(text.splitlines(), 1):
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        where = f"{source}:{number}"
        columns = line.split("\t")
        if len(columns) > 3:
            raise TargetInputError(
                f"{where}: expected at most 3 TAB-separated columns (URL, label, group)"
            )
        url = columns[0].strip()
        if not url:
            raise TargetInputError(f"{where}: the first column must be a URL")
        label = _bounded_text(columns[1], "label", where, _MAX_LABEL_CHARS) if len(columns) > 1 else None
        group = _bounded_text(columns[2], "group", where, _MAX_GROUP_CHARS) if len(columns) > 2 else None
        rows.append(TargetRow(url=url, label=label, group=group, source=where))
    return rows


def _string_mapping(value: Any, name: str, source: str) -> dict[str, str]:
    if value is None:
        return {}
    if not isinstance(value, Mapping) or not all(
        isinstance(key, str) and isinstance(item, str) for key, item in value.items()
    ):
        raise TargetInputError(f"{source}: auth.{name} must map names to string values")
    return dict(value)


def _basic_auth(value: Any, source: str) -> tuple[str, str] | None:
    if value is None:
        return None
    if isinstance(value, str) and ":" in value:
        user, password = value.split(":", 1)
        return user, password
    if (
        isinstance(value, list)
        and len(value) == 2
        and all(isinstance(part, str) for part in value)
    ):
        return value[0], value[1]
    raise TargetInputError(f"{source}: auth.basic_auth must be 'user:password' or [user, password]")


def _parse_auth(value: Any, source: str, base_dir: Path) -> TargetAuth | None:
    if value is None:
        return None
    if not isinstance(value, Mapping):
        raise TargetInputError(f"{source}: auth must be a mapping")
    unknown = sorted(str(key) for key in set(value) - _AUTH_KEYS)
    if unknown:
        raise TargetInputError(f"{source}: unknown auth keys {unknown}")
    bearer = value.get("bearer_token")
    if bearer is not None and not isinstance(bearer, str):
        raise TargetInputError(f"{source}: auth.bearer_token must be a string")
    try:
        credentials = CredentialSet(
            headers=_string_mapping(value.get("headers"), "headers", source),
            cookies=_string_mapping(value.get("cookies"), "cookies", source),
            bearer_token=bearer or None,
            basic_auth=_basic_auth(value.get("basic_auth"), source),
        )
    except ValueError as error:
        raise TargetInputError(f"{source}: invalid auth: {error}") from error
    records: tuple[ImportedCookie, ...] = ()
    cookies_file = value.get("cookies_file")
    if cookies_file is not None:
        if not isinstance(cookies_file, str) or not cookies_file.strip():
            raise TargetInputError(f"{source}: auth.cookies_file must be a file path")
        path = Path(cookies_file.strip())
        if not path.is_absolute():
            path = base_dir / path
        if not path.is_file():
            raise TargetInputError(f"{source}: auth.cookies_file does not exist: {path}")
        try:
            records = import_cookie_records(str(path))
        except (OSError, ValueError) as error:
            raise TargetInputError(
                f"{source}: auth.cookies_file could not be read: {error}"
            ) from error
    if credentials.is_empty() and not records:
        return None
    return TargetAuth(credentials=credentials, cookie_records=records)


def parse_targets_document(
    data: Any, *, source: str = "targets", base_dir: Path | None = None
) -> list[TargetRow]:
    """Parse the structured (YAML / JSON) format: ``{"targets": [{label?, group?, urls, auth?}]}``.

    Each item names its URLs in ``urls`` (a list) or ``url`` (one string). Without a label the
    item's URLs are grouped by the target mode exactly like positional URLs; with one, every URL
    of every item carrying that label is an entry of the same target. A relative
    ``auth.cookies_file`` is resolved against ``base_dir`` (the targets file's directory).
    """
    directory = base_dir if base_dir is not None else Path.cwd()
    if not isinstance(data, Mapping) or set(data) != {"targets"}:
        raise TargetInputError(f"{source}: expected a mapping with exactly one key, 'targets'")
    items = data["targets"]
    if not isinstance(items, list):
        raise TargetInputError(f"{source}: 'targets' must be a list")
    rows: list[TargetRow] = []
    for number, item in enumerate(items, 1):
        where = f"{source}: targets[{number}]"
        if not isinstance(item, Mapping):
            raise TargetInputError(f"{where}: each target must be a mapping")
        unknown = sorted(str(key) for key in set(item) - _TARGET_ITEM_KEYS)
        if unknown:
            raise TargetInputError(f"{where}: unknown keys {unknown}")
        if ("urls" in item) == ("url" in item):
            raise TargetInputError(f"{where}: give exactly one of 'urls' or 'url'")
        urls = item["urls"] if "urls" in item else [item["url"]]
        if not isinstance(urls, list) or not urls or not all(isinstance(url, str) for url in urls):
            raise TargetInputError(f"{where}: 'urls' must be a non-empty list of strings")
        label = _bounded_text(item.get("label"), "label", where, _MAX_LABEL_CHARS)
        group = _bounded_text(item.get("group"), "group", where, _MAX_GROUP_CHARS)
        auth = _parse_auth(item.get("auth"), where, directory)
        for url in urls:
            text = url.strip()
            if not text:
                raise TargetInputError(f"{where}: empty URL")
            if len(text.encode("utf-8", errors="surrogatepass")) > MAX_TARGETS_LINE_BYTES:
                raise TargetInputError(
                    f"{where}: URL is longer than {MAX_TARGETS_LINE_BYTES} bytes"
                )
            rows.append(TargetRow(url=text, label=label, group=group, auth=auth, source=where))
    return rows


def _detect_format(text: str) -> Literal["json", "yaml", "text"]:
    """Format of a targets file without a telling suffix (stdin, ``.txt``-less names)."""
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if stripped.startswith(("{", "[")):
            return "json"
        if stripped.startswith("targets:"):
            return "yaml"
        return "text"
    return "text"


def _structured_errors() -> tuple[type[Exception], ...]:
    """Errors a JSON or YAML load raises for malformed input (PyYAML has its own hierarchy)."""
    try:
        import yaml
    except ImportError:
        return (ValueError, RecursionError)
    return (ValueError, RecursionError, yaml.YAMLError)


def parse_targets_content(
    content: bytes, *, source: str, suffix: str = "", base_dir: Path | None = None
) -> list[TargetRow]:
    """Parse targets-file bytes.

    ``.json`` / ``.yaml`` / ``.yml`` are structured, ``.txt`` / ``.tsv`` / ``.list`` are text;
    any other name (and stdin) is detected from the first meaningful line. Files over
    16 MiB and lines over 8 KiB are rejected.
    """
    if len(content) > MAX_TARGETS_FILE_BYTES:
        raise TargetInputError(f"{source}: larger than {MAX_TARGETS_FILE_BYTES} bytes")
    try:
        text = content.decode("utf-8-sig")
    except UnicodeDecodeError as error:
        raise TargetInputError(f"{source}: not UTF-8 text") from error
    _check_line_lengths(text, source)
    lowered = suffix.lower()
    kind: Literal["json", "yaml", "text"]
    if lowered in _STRUCTURED_SUFFIXES:
        kind = "json" if _STRUCTURED_SUFFIXES[lowered] == "json" else "yaml"
    elif lowered in _TEXT_SUFFIXES:
        kind = "text"
    else:
        kind = _detect_format(text)
    if kind == "text":
        return parse_targets_text(text, source=source)
    try:
        if kind == "json":
            data = json.loads(text)
        else:
            from bundleInspector.utils.yaml_loader import load_yaml

            data = load_yaml(text)
    except _structured_errors() as error:
        raise TargetInputError(f"{source}: invalid {kind.upper()}: {error}") from error
    return parse_targets_document(data, source=source, base_dir=base_dir)


def read_targets_file(path: str, *, stdin: IO[bytes] | None = None) -> list[TargetRow]:
    """Read ``--targets-file PATH``; ``-`` reads standard input (format detected from content)."""
    if path == "-":
        stream = stdin if stdin is not None else sys.stdin.buffer
        return parse_targets_content(stream.read(MAX_TARGETS_FILE_BYTES + 1), source="<stdin>")
    file_path = Path(path)
    try:
        with file_path.open("rb") as handle:
            content = handle.read(MAX_TARGETS_FILE_BYTES + 1)
    except OSError as error:
        raise TargetInputError(f"{path}: cannot be read: {error.strerror or error}") from error
    return parse_targets_content(
        content,
        source=str(path),
        suffix=file_path.suffix,
        base_dir=file_path.resolve().parent,
    )


# =============================================================================
# Plan
# =============================================================================

@dataclass
class TargetSpec:
    """One target of a plan: its identity, entries and (optional) credentials."""

    id: str
    key: str
    label: str
    group: str | None
    entry_urls: list[str]
    origin: str
    blocked_reason: str | None = None
    auth: TargetAuth | None = None

    @property
    def blocked(self) -> bool:
        return self.blocked_reason is not None

    @property
    def page_hosts(self) -> frozenset[str]:
        """``host[:port]`` of every entry: the hosts this target's own crawl stays on."""
        if self.blocked:
            return frozenset()
        return frozenset(host for host in map(page_host_key, self.entry_urls) if host)

    def to_scan_target(
        self,
        *,
        status: TargetStatus,
        status_reason: str | None = None,
        sub_job_id: str | None = None,
        final_urls: Sequence[str] = (),
        started_at: datetime | None = None,
        completed_at: datetime | None = None,
        duration_seconds: float = 0.0,
    ) -> ScanTarget:
        """The target's report record with one run's outcome."""
        return ScanTarget(
            id=self.id,
            key=self.key,
            label=self.label,
            group=self.group,
            entry_urls=list(self.entry_urls),
            origin=self.origin,
            final_urls=list(dict.fromkeys(final_urls))[:MAX_FINAL_URLS],
            sub_job_id=sub_job_id,
            status=status,
            status_reason=status_reason,
            started_at=started_at,
            completed_at=completed_at,
            duration_seconds=max(0.0, float(duration_seconds)),
        )


@dataclass
class TargetPlan:
    """The ordered targets of one scan input."""

    mode: TargetMode
    targets: list[TargetSpec] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)

    @property
    def runnable(self) -> list[TargetSpec]:
        """Targets with a valid entry, in plan order."""
        return [target for target in self.targets if not target.blocked]

    @property
    def blocked(self) -> list[TargetSpec]:
        return [target for target in self.targets if target.blocked]

    @property
    def seed_urls(self) -> list[str]:
        """Every valid entry URL, in target order then entry order, without duplicates."""
        return list(dict.fromkeys(url for target in self.runnable for url in target.entry_urls))

    def uses_runner(self) -> bool:
        """Whether this input runs as per-target sub-jobs (two or more targets, not ``single``)."""
        return self.mode != "single" and len(self.targets) >= 2

    def excluded_page_hosts(self, target: TargetSpec) -> list[str]:
        """The other targets' page hosts that ``target``'s crawl must not follow links into.

        A host that is also one of ``target``'s own entry hosts stays crawlable (two ``url``-mode
        targets on one site still crawl their own site).
        """
        others: set[str] = set()
        for other in self.runnable:
            if other.id != target.id:
                others.update(other.page_hosts)
        return sorted(others - target.page_hosts)


def _add_unique(target: TargetSpec, url: str) -> None:
    if url not in target.entry_urls:
        target.entry_urls.append(url)


def build_targets(
    urls: Sequence[str],
    rows: Sequence[TargetRow] = (),
    *,
    mode: TargetMode = "origin",
    group: str | None = None,
) -> TargetPlan:
    """Build the ordered target plan of one scan input (F01 §7.3).

    Positional ``urls`` come first (each carries ``group``, the ``--target-group``), then the
    targets-file ``rows``. A target's key is ``label:<label>`` when a label is given, otherwise
    ``origin:<origin>`` (``origin`` / ``single`` mode) or ``url:<normalized URL>`` (``url``
    mode); its id is ``"t-" + sha256(key)[:12]`` and its default label ``host[:port]``. An entry
    that is not an http(s) URL with a host becomes a target of its own (key ``url:<as given>``)
    with status ``blocked``. Targets are ordered by the first appearance of their first entry;
    duplicate entries of one target are dropped. One target given two different groups or two
    different ``auth`` blocks is an input error.
    """
    if mode not in TARGET_MODES:
        raise TargetInputError(f"unknown target mode {mode!r}")
    group_name = _bounded_text(group, "--target-group", "--target-group", _MAX_GROUP_CHARS)
    all_rows: list[TargetRow] = []
    for url in urls:
        if len(url.encode("utf-8", errors="surrogatepass")) > MAX_TARGETS_LINE_BYTES:
            raise TargetInputError(f"URL argument is longer than {MAX_TARGETS_LINE_BYTES} bytes")
        all_rows.append(TargetRow(url=url.strip(), group=group_name))
    all_rows.extend(rows)
    by_key: dict[str, TargetSpec] = {}
    for row in all_rows:
        normalized = normalize_target_url(row.url)
        if normalized is None:
            key = f"url:{row.url}"
            if key not in by_key:
                by_key[key] = TargetSpec(
                    id=target_id(key), key=key, label=(row.label or row.url)[:_MAX_LABEL_CHARS],
                    group=row.group, entry_urls=[row.url], origin="",
                    blocked_reason=BLOCKED_URL_INVALID,
                )
            continue
        if row.label is not None:
            key = f"label:{row.label}"
        elif mode == "url":
            key = f"url:{normalized}"
        else:
            key = f"origin:{target_origin(normalized)}"
        target = by_key.get(key)
        if target is None:
            by_key[key] = TargetSpec(
                id=target_id(key), key=key,
                label=row.label or page_host_key(normalized) or normalized,
                group=row.group, entry_urls=[normalized], origin=target_origin(normalized),
                auth=row.auth,
            )
            continue
        if row.group is not None and target.group != row.group:
            if target.group is not None:
                raise TargetInputError(
                    f"{row.source}: target {target.label!r} is given two groups "
                    f"({target.group!r} and {row.group!r})"
                )
            target.group = row.group
        if row.auth is not None and target.auth != row.auth:
            if target.auth is not None:
                raise TargetInputError(
                    f"{row.source}: target {target.label!r} is given two different auth blocks"
                )
            target.auth = row.auth
        _add_unique(target, normalized)
    plan = TargetPlan(mode=mode, targets=list(by_key.values()))
    if len(plan.targets) > TARGET_COUNT_WARNING:
        plan.warnings.append(
            f"{len(plan.targets)} targets: more than {TARGET_COUNT_WARNING} make the run long "
            "and the dashboard large"
        )
    return plan


def target_auth_per_origin(target: TargetSpec) -> dict[str, CredentialSet]:
    """The target's own credentials as ``auth.per_origin`` entries, one per entry origin."""
    per_origin: dict[str, CredentialSet] = {}
    if target.auth is None:
        return per_origin
    for url in target.entry_urls:
        origin = normalized_origin(url)
        # The canonical `auth.per_origin` key, so it replaces a run-wide entry for the same
        # origin instead of colliding with it.
        if origin is not None and origin_key(origin) not in per_origin:
            per_origin[origin_key(origin)] = target.auth.for_host(origin[1])
    return per_origin


# =============================================================================
# Rollups
# =============================================================================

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


def issue_target_ids(details: object) -> list[str]:
    """The target ids a completeness issue names (``details.target_id`` / ``target_ids``)."""
    if not isinstance(details, Mapping):
        return []
    ids: list[Any] = [details.get("target_id")]
    listed = details.get("target_ids")
    if isinstance(listed, list):
        ids.extend(listed)
    return sorted({tid for tid in ids if isinstance(tid, str)})


class TargetRollups:
    """Consume each record once. A shared record contributes once to its group.

    Severity and tier are counted on the dashboard KPI basis: the effective severity and risk
    tier of `core.triage` unless the caller passes the presentation value it shows. The candidate
    / confirmed / demoted split uses the effective triage contract (`finding_is_noise`). A
    completeness issue that names no known target is run-wide: it is listed in
    ``coverage_run_wide`` and changes no target's coverage status.
    """

    def __init__(
        self, report: Any, admit_unique: Callable[[Scope, str, str], bool] | None = None
    ):
        self.targets = {target.id: target for target in report.targets}
        self.groups = {tid: t.group for tid, t in self.targets.items() if t.group}
        self.rows: dict[Scope, dict[str, Any]] = {("target", tid): _empty() for tid in self.targets}
        self.rows.update({("group", group): _empty() for group in self.groups.values() if group})
        self.coverage: dict[str, list[int]] = {tid: [] for tid in (*self.targets, UNATTRIBUTED)}
        self.coverage_run_wide: list[int] = []
        self._seen: set[tuple[Scope, str, str]] = set()
        self.admit_unique = admit_unique or self._admit_unique
        for tid, target in self.targets.items():
            if target.status != "complete":
                for scope in self._scopes([tid]):
                    self.rows[scope]["coverage_status"] = "partial"
        for index, issue in enumerate(report.completeness.issues):
            tids = [tid for tid in issue_target_ids(issue.details) if tid in self.targets]
            if not tids:
                self.coverage_run_wide.append(index)
                continue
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

    def finding(
        self,
        finding: Finding,
        group_id: str | None = None,
        *,
        severity: str | None = None,
        tier: str | None = None,
    ) -> list[str]:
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
        shown_severity = severity if severity is not None else finding_effective_severity(finding)
        shown_tier = tier if tier is not None else finding_effective_risk_tier(finding)
        for scope in self._scopes(tids):
            row = self.rows[scope]
            row["findings_total"] += 1
            row[state] += 1
            row["shared_findings"] += int(len(tids) > 1)
            for axis, value in (
                ("severity", shown_severity),
                ("category", category.value if category is not None else None),
                ("tier", shown_tier),
            ):
                if value is not None:
                    counts = row["findings_by_" + axis]
                    counts[value] = counts.get(value, 0) + 1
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
            "coverage_run_wide": list(self.coverage_run_wide),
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
            "coverage_run_wide": result["coverage_run_wide"],
        }


def target_rollups(report: Any) -> dict[str, Any]:
    """Per-target and per-group rollups of a report (or journal command report) with targets."""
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
