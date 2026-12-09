"""Native SARIF from one authenticated package, with disposable disk indexes.

Only the bounded header, current package page/record and native projected
result are retained. SQLite has a page-cache target and a hard file quota; those
limits are not a process-RSS bound or a bound on consumer-retained output.
"""

from __future__ import annotations

import json
import os
import sqlite3
import stat
import tempfile
from collections.abc import Callable, Generator, Iterator
from pathlib import Path
from types import SimpleNamespace
from typing import Any

from bundleInspector.reporter import sarif_reporter as native
from bundleInspector.reporter.package_output import (
    StoredPackageSnapshot,
    _admit_snapshot,
    _package_header,
)
from bundleInspector.reporter.record_source import _PackageRecordSource, _RecordSource
from bundleInspector.reporter.streaming import iter_json_chunks
from bundleInspector.storage.atomic import (
    UnsafePathError,
    _set_private_mode,
    _verify_regular_identity,
    safe_regular_file_stat,
)
from bundleInspector.storage.private_spool import spool_parent

MAX_INDEX_BYTES = 256 * 1024 * 1024
INDEX_CACHE_BYTES = 2 * 1024 * 1024
_PAGE_BYTES = 4096
_REPORTER_CLASS = native.SARIFReporter
_REPORTER_INIT = native.SARIFReporter.__init__
_HOOK_NAMES = (
    "_generate_tool", "_generate_rules", "_generate_invocation", "_generate_taxonomies",
    "_artifact_to_sarif", "_finding_to_result", "_stable_fingerprint", "_result_rule_id",
    "_get_rule_id", "_custom_rule_name", "_severity_to_level", "_generate_locations",
    "_generate_related_locations", "_generate_code_flows",
    "_target_properties",
)
_HOOKS = tuple((name, getattr(native.SARIFReporter, name)) for name in _HOOK_NAMES)
_SEMANTIC_NAMES = (
    "finding_effective_severity", "finding_effective_risk_tier",
    "finding_effective_risk_score", "is_route_inventory_finding",
)
_SEMANTICS = tuple((name, getattr(native, name)) for name in _SEMANTIC_NAMES)
_CONSTANT_NAMES = (
    "SARIF_SCHEMA", "SARIF_VERSION", "TOOL_NAME", "TOOL_FULL_NAME", "TOOL_INFO_URI",
)
_CONSTANTS = tuple((name, getattr(native.SARIFReporter, name)) for name in _CONSTANT_NAMES)
_VERSION = native.__version__


class PackageSARIFError(ValueError):
    """The fixed native package projection or its disposable index is unavailable."""


class PackageSARIFLimitError(PackageSARIFError):
    """The disposable index exceeded its explicit byte budget."""


def _check_native(reporter: native.SARIFReporter | None = None) -> None:
    if (
        native.SARIFReporter is not _REPORTER_CLASS
        or native.SARIFReporter.__init__ is not _REPORTER_INIT
        or any(getattr(native.SARIFReporter, name) is not method for name, method in _HOOKS)
        or any(getattr(native, name) is not function for name, function in _SEMANTICS)
        or any(
            type(getattr(native.SARIFReporter, name)) is not str
            or getattr(native.SARIFReporter, name) != value
            for name, value in _CONSTANTS
        )
        or type(native.__version__) is not str or native.__version__ != _VERSION
        or (reporter is not None and (
            type(reporter) is not _REPORTER_CLASS
            or set(vars(reporter)) != {"mask_secrets", "secret_visible_chars", "recordwise_redaction"}
            or type(reporter.secret_visible_chars) is not int or reporter.secret_visible_chars != 4
            or reporter.recordwise_redaction is not True
        ))
    ):
        raise PackageSARIFError("native package SARIF projection changed")


def _directory_identity(path: Path) -> tuple[int, int]:
    value = path.lstat()
    if (
        not stat.S_ISDIR(value.st_mode) or stat.S_ISLNK(value.st_mode)
        or getattr(value, "st_file_attributes", 0) & 0x400
    ):
        raise UnsafePathError("SARIF index directory is unsafe")
    return value.st_dev, value.st_ino


def _key(value: str) -> bytes:
    # SQLite TEXT does not accept lone surrogates. BLOB identity matches
    # Python's exact string equality, including NUL and surrogate code points.
    if type(value) is not str:
        raise PackageSARIFError("SARIF index key is invalid")
    return value.encode("utf-8", "surrogatepass")


class _Index:
    def __init__(self) -> None:
        self.directory: Path | None = None
        self.path: Path | None = None
        self.descriptor: int | None = None
        self.identity: tuple[int, int] | None = None
        self.connection: sqlite3.Connection | None = None
        self.pins: tuple[tuple[Path, tuple[int, int]], ...] = ()
        self.custom_rules = 0
        self.closed = False
        if type(MAX_INDEX_BYTES) is not int or MAX_INDEX_BYTES < _PAGE_BYTES:
            raise PackageSARIFLimitError("stored report SARIF index byte limit is invalid")
        self.limit = MAX_INDEX_BYTES // _PAGE_BYTES * _PAGE_BYTES
        try:
            temporary_base = spool_parent().resolve(strict=True)
            self.directory = Path(tempfile.mkdtemp(prefix="bundleinspector-sarif-", dir=temporary_base))
            # Adopt our fresh directory before validating any fallible ancestor.
            self.pins = ((self.directory, _directory_identity(self.directory)),)
            for path in self.directory.parents:
                self.pins += ((path, _directory_identity(path)),)
            descriptor, filename = tempfile.mkstemp(prefix="index-", suffix=".sqlite3", dir=self.directory)
            self.descriptor, self.path = descriptor, Path(filename)
            opened = os.fstat(descriptor)
            self.identity = opened.st_dev, opened.st_ino
            _set_private_mode(descriptor, self.path)
            self._check()
            # The file already exists and its original descriptor stays open.
            # mode=rw cannot silently create another database if it disappears.
            self.connection = sqlite3.connect(self.path.as_uri() + "?mode=rw", uri=True)
            self._check()
            for statement in (
                f"PRAGMA page_size={_PAGE_BYTES}", "PRAGMA journal_mode=OFF",
                "PRAGMA synchronous=OFF", "PRAGMA temp_store=FILE", "PRAGMA mmap_size=0",
                f"PRAGMA cache_size=-{INDEX_CACHE_BYTES // 1024}", "PRAGMA cache_spill=ON",
                f"PRAGMA max_page_count={self.limit // _PAGE_BYTES}",
            ):
                self.execute(statement).close()
            self.execute(
                "CREATE TABLE assets (url BLOB NOT NULL, digest BLOB NOT NULL, ordinal INTEGER NOT NULL, "
                "PRIMARY KEY(url,digest)) WITHOUT ROWID"
            ).close()
            self.execute(
                "CREATE TABLE fingerprints (id BLOB PRIMARY KEY, value TEXT NOT NULL) WITHOUT ROWID"
            ).close()
            self.execute(
                "CREATE TABLE rules (id BLOB PRIMARY KEY, ordinal INTEGER NOT NULL UNIQUE, "
                "payload BLOB NOT NULL) WITHOUT ROWID"
            ).close()
            self.execute("BEGIN").close()
        except BaseException:
            self.close()
            raise

    def _directories(self) -> None:
        for path, identity in self.pins:
            if _directory_identity(path) != identity:
                raise UnsafePathError("SARIF index directory changed")

    def _check(self) -> None:
        self._directories()
        if self.descriptor is not None and self.path is not None:
            value = _verify_regular_identity(self.path, self.descriptor)
            if self.identity is not None and (value.st_dev, value.st_ino) != self.identity:
                raise UnsafePathError("SARIF index file identity changed")
            if value.st_size > self.limit:
                raise PackageSARIFLimitError("stored report SARIF index exceeds its byte limit")

    def execute(self, statement: str, parameters: tuple = ()) -> sqlite3.Cursor:
        if self.connection is None:
            raise PackageSARIFError("stored report SARIF index is unavailable")
        try:
            return self.connection.execute(statement, parameters)
        except sqlite3.Error as exc:
            if getattr(exc, "sqlite_errorcode", None) == getattr(sqlite3, "SQLITE_FULL", 13) or (
                str(exc) == "database or disk is full"
            ):
                raise PackageSARIFLimitError("stored report SARIF index exceeds its byte limit") from None
            raise PackageSARIFError("stored report SARIF index failed") from None

    def add_asset(self, asset: Any, ordinal: int) -> None:
        self.execute(
            "INSERT INTO assets VALUES (?,?,?) ON CONFLICT(url,digest) DO UPDATE SET ordinal=-1",
            (_key(asset.url), _key(asset.content_hash), ordinal),
        ).close()

    def add_fingerprint(self, finding_id: str, fingerprint: str) -> None:
        self.execute(
            "INSERT INTO fingerprints VALUES (?,?) ON CONFLICT(id) DO UPDATE SET value=excluded.value",
            (_key(finding_id), fingerprint),
        ).close()

    def has_rule(self, rule_id: str) -> bool:
        cursor = self.execute("SELECT 1 FROM rules WHERE id=?", (_key(rule_id),))
        try:
            return cursor.fetchone() is not None
        finally:
            cursor.close()

    def add_rule(self, rule: dict[str, Any], ordinal: int) -> None:
        payload = bytearray()
        for part in iter_json_chunks(rule, ensure_ascii=True, separators=(",", ":")):
            encoded = part.encode("ascii")
            if len(payload) + len(encoded) > self.limit:
                raise PackageSARIFLimitError("stored report SARIF rule exceeds the index byte limit")
            payload.extend(encoded)
        self.execute("INSERT INTO rules VALUES (?,?,?)", (_key(rule["id"]), ordinal, bytes(payload))).close()
        self.custom_rules += 1

    def finish(self) -> None:
        self.execute("COMMIT").close()
        self.execute("PRAGMA query_only=ON").close()
        self._check()

    def rules(self) -> Iterator[dict[str, Any]]:
        self._check()
        # UNIQUE(ordinal) supplies the order; no report-wide sort is needed.
        cursor = self.execute("SELECT payload FROM rules ORDER BY ordinal")
        try:
            while (row := cursor.fetchone()) is not None:
                value = json.loads(row[0])
                if type(value) is not dict:
                    raise PackageSARIFError("stored report SARIF rule is invalid")
                del row
                yield value
                del value
        finally:
            try:
                cursor.close()
            except sqlite3.ProgrammingError:
                if not self.closed:
                    raise
        self._check()

    def close(self) -> None:
        if self.closed:
            return
        self.closed = True
        failure = None
        if self.connection is not None:
            try:
                self.connection.close()
            except BaseException as exc:
                failure = exc
            self.connection = None
        removable = False
        if self.descriptor is not None:
            try:
                self._directories()
                if self.path is None:
                    raise UnsafePathError("SARIF index cleanup identity changed")
                value = _verify_regular_identity(self.path, self.descriptor)
                identity = value.st_dev, value.st_ino
                if self.identity is None:
                    self.identity = identity
                if identity != self.identity:
                    raise UnsafePathError("SARIF index cleanup identity changed")
                removable = True
            except BaseException as exc:
                if failure is None:
                    failure = exc
            finally:
                try:
                    os.close(self.descriptor)
                except BaseException as exc:
                    removable = False
                    if failure is None:
                        failure = exc
                self.descriptor = None
        if removable:
            try:
                self._directories()
                if self.path is None:
                    raise UnsafePathError("SARIF index cleanup identity changed")
                value = safe_regular_file_stat(self.path)
                if (value.st_dev, value.st_ino) != self.identity:
                    raise UnsafePathError("SARIF index cleanup identity changed")
                self.path.unlink()
            except BaseException as exc:
                if failure is None:
                    failure = exc
        if self.directory is not None:
            try:
                self._directories()
                if self.pins and _directory_identity(self.directory) == self.pins[0][1]:
                    # Never recursively delete unknown or replaced contents.
                    self.directory.rmdir()
            except BaseException as exc:
                if failure is None:
                    failure = exc
        if failure is not None:
            raise failure

    def __enter__(self) -> _Index:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()


class _Artifacts:
    def __init__(self, index: _Index) -> None:
        self.index = index

    def get(self, key: tuple[str, str], default: Any = None) -> Any:
        cursor = self.index.execute("SELECT ordinal FROM assets WHERE url=? AND digest=?", (_key(key[0]), _key(key[1])))
        try:
            row = cursor.fetchone()
            return default if row is None else None if row[0] < 0 else row[0]
        finally:
            cursor.close()


class _Fingerprints:
    def __init__(self, index: _Index) -> None:
        self.index = index

    def get(self, key: str, default: Any = None) -> Any:
        cursor = self.index.execute("SELECT value FROM fingerprints WHERE id=?", (_key(key),))
        try:
            row = cursor.fetchone()
            return default if row is None else row[0]
        finally:
            cursor.close()


class _Array(list):
    def __init__(self, count: int, iterate: Callable[[], Iterator[Any]]) -> None:
        super().__init__()
        self._count = count
        self.iterate = iterate

    def __len__(self) -> int:
        return self._count

    def __iter__(self) -> Iterator[Any]:
        return self.iterate()


def iter_package_sarif(snapshot: StoredPackageSnapshot) -> Generator[str, None, None]:
    """Render one issued generation; index resources live only during iteration."""
    def chunks() -> Generator[str, None, None]:
        package = _admit_snapshot(snapshot)
        package.validate_pages()
        header = _package_header(package)
        yield from iter_record_sarif(
            _PackageRecordSource(package, header, lambda: _admit_snapshot(snapshot)),
        )

    return chunks()


def iter_record_sarif(source: _RecordSource) -> Generator[str, None, None]:
    """Render private completed records while the caller owns their source."""
    def chunks() -> Generator[str, None, None]:
        source.validate()
        header = source.header()
        _check_native()
        reporter = _REPORTER_CLASS(recordwise_redaction=True)
        _check_native(reporter)
        tool = reporter._generate_tool()
        builtins = tool["driver"]["rules"]
        builtin_ids = {rule["id"] for rule in builtins}
        with _Index() as index:
            for ordinal, asset in enumerate(source.records("assets")):
                index.add_asset(asset, ordinal)
                del asset
            for ordinal, finding in enumerate(source.records("findings")):
                _check_native(reporter)
                rule_id = reporter._result_rule_id(finding)
                index.add_fingerprint(finding.id, reporter._stable_fingerprint(finding, rule_id))
                if rule_id not in builtin_ids and not index.has_rule(rule_id):
                    # The native helper sees one fresh finding. Its fixed nine
                    # built-ins remain constant-sized; only the custom rule is stored.
                    custom_rules = reporter._generate_rules(SimpleNamespace(findings=(finding,)))
                    if len(custom_rules) != len(builtins) + 1 or custom_rules[-1]["id"] != rule_id:
                        raise PackageSARIFError("native package SARIF rule projection changed")
                    index.add_rule(custom_rules[-1], ordinal)
                    del custom_rules
                del finding
            # Whole-Report decoding validates these too, even though SARIF has
            # no sections for them. Do not silently accept invalid unused data.
            for kind in ("correlations", "clusters"):
                for record in source.records(kind):
                    del record
            index.finish()
            artifacts, fingerprints = _Artifacts(index), _Fingerprints(index)

            def rules() -> Iterator[dict[str, Any]]:
                yield from builtins
                yield from index.rules()

            def artifact_rows() -> Iterator[dict[str, Any]]:
                for ordinal, asset in enumerate(source.records("assets")):
                    _check_native(reporter)
                    result = reporter._artifact_to_sarif(asset, ordinal)
                    del asset
                    yield result
                    del result

            def result_rows() -> Iterator[dict[str, Any]]:
                for finding in source.records("findings"):
                    _check_native(reporter)
                    result = reporter._finding_to_result(finding, header, fingerprints, artifacts)
                    del finding
                    yield result
                    del result

            tool["driver"]["rules"] = _Array(len(builtins) + index.custom_rules, rules)
            _check_native(reporter)
            run = {
                "tool": tool,
                "invocations": [reporter._generate_invocation(header)],
                "artifacts": _Array(source.counts["assets"], artifact_rows),
                "results": _Array(source.counts["findings"], result_rows),
                "taxonomies": reporter._generate_taxonomies(),
                **reporter._target_properties(header),
            }
            yield from iter_json_chunks({
                "$schema": reporter.SARIF_SCHEMA,
                "version": reporter.SARIF_VERSION,
                "runs": [run],
            }, indent=2, ensure_ascii=False)
            _check_native(reporter)
            index._check()
            source.validate()

    return chunks()


__all__ = ["iter_package_sarif", "PackageSARIFError", "PackageSARIFLimitError"]
