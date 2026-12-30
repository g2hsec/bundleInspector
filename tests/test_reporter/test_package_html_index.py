"""Owned SQLite lifetime and lazy native JSON views for package HTML."""

from __future__ import annotations

import asyncio
import json
import os
from collections.abc import ItemsView, KeysView, ValuesView

import pytest

from bundleInspector.reporter import package_html_index as indexing
from bundleInspector.reporter.package_html_index import (
    HTMLIndex,
    PackageHTMLIndexError,
    PackageHTMLIndexLimitError,
    dump,
    key,
    load,
)
from bundleInspector.reporter.streaming import ProjectedObject, iter_json_chunks


@pytest.fixture(autouse=True)
def local_workspace(tmp_path, monkeypatch):
    monkeypatch.setattr(indexing.tempfile, "gettempdir", lambda: str(tmp_path))


def test_nested_lazy_views_preserve_order_unicode_and_read_only_semantics(tmp_path):
    with HTMLIndex() as index:
        index.execute("CREATE TABLE records (section TEXT, ordinal INTEGER, payload BLOB)").close()
        values = [{"text": "unicode \ud800\u0000 \u2603"}, {"text": "second"}, {"text": "third"}]
        for ordinal, value in enumerate(values):
            index.execute("INSERT INTO records VALUES (?,?,?)", (
                "first" if ordinal < 2 else "second", ordinal, index.dump(value),
            )).close()
        for command in (
            "SAVEPOINT scratch", "ROLLBACK TO scratch", "RELEASE scratch",
            "-- ignored comment\nrollback;", "/* ignored comment */ savepoint/* gap */scratch",
        ):
            with pytest.raises(PackageHTMLIndexError, match="rollback operations are unsupported"):
                index.execute(command)
        assert index.scalar("SELECT COUNT(*) FROM records") == 3
        assert index.one("SELECT ordinal FROM records WHERE ordinal=?", (8,)) is None
        assert index.scalar("SELECT ordinal FROM records WHERE ordinal=?", (8,)) is None
        projected = []

        def section(row):
            projected.append(row[0])
            return row[0], index.array(
                "SELECT payload FROM records WHERE section=? ORDER BY ordinal", (row[0],),
                project=lambda child: index.load(child[0]),
            )

        sections = index.mapping(
            "SELECT section FROM records GROUP BY section ORDER BY MIN(ordinal)",
            project=section,
        )
        all_values = index.array("SELECT payload FROM records ORDER BY ordinal", project=lambda row: load(row[0]))
        assert isinstance(sections, ProjectedObject) and not isinstance(sections, dict)
        assert list.__len__(all_values) == 0
        assert len(sections) == 2 and sections and all_values
        views = sections.items(), sections.keys(), sections.values()
        assert all(isinstance(view, kind) for view, kind in zip(views, (ItemsView, KeysView, ValuesView), strict=True))
        assert [len(view) for view in views] == [2, 2, 2]
        assert projected == [], "constructing and sizing views must not project any record"
        items = iter(views[0])
        assert next(items)[0] == "first"
        assert projected == ["first"], "advancing a view must project only its current row"
        items.close()
        assert not index._cursors
        assert list(sections.keys()) == ["first", "second"]
        assert list(reversed(sections)) == ["second", "first"]
        assert sections.get("missing", "default") == "default"
        assert "first" in sections and "missing" not in sections
        assert all_values[-1] == values[-1]
        assert list(all_values[::-1]) == values[::-1]
        assert all_values == values and all_values != []
        with pytest.raises(IndexError):
            _ = all_values[3]
        with pytest.raises(KeyError):
            _ = sections["missing"]
        with pytest.raises(TypeError):
            all_values.append({})
        with pytest.raises(TypeError):
            all_values[0] = {}
        with pytest.raises(TypeError):
            sections.update({"new": []})
        with pytest.raises(TypeError):
            sections["first"] = []
        index.finish()
        index.finish()
        rendered = "".join(iter_json_chunks({"sections": sections}, ensure_ascii=True))
        expected = {"first": values[:2], "second": values[2:]}
        assert json.loads(rendered) == {"sections": expected}
        assert list(sections.values()) == list(expected.values())
        assert sections == expected
        assert index.key("a\ud800\0") == key("a\ud800\0")
        with pytest.raises(PackageHTMLIndexError):
            index.execute("INSERT INTO records VALUES ('late',5,?)", (dump(None),))
        assert not index._cursors
        path, directory, descriptor = index.path, index.directory, index.descriptor
    assert index.closed and not path.exists() and not directory.exists()
    assert not list(tmp_path.iterdir())
    with pytest.raises(OSError):
        os.fstat(descriptor)


def test_inert_json_rejects_hooks_cycles_ambiguous_values_and_exact_record_overflow(monkeypatch):
    class CustomList(list):
        def __iter__(self):
            pytest.fail("custom list traversal must not run")

    class CustomDict(dict):
        def items(self):
            pytest.fail("custom mapping traversal must not run")

    cycle = []
    cycle.append(cycle)
    for value in (CustomList([1]), CustomDict(a=1), cycle, {1: "key"}, float("inf"), object()):
        with pytest.raises(PackageHTMLIndexError):
            dump(value)
    for blob in (b'{"x":1,"x":2}', b"NaN", b"1e10000", b"\xff", b"[broken]"):
        with pytest.raises(PackageHTMLIndexError):
            load(blob)
    value = {"string": "\ud800\x00\u2603", "numbers": [None, True, -2, 1.25], "tuple": (1, 2)}
    assert load(dump(value)) == {**value, "tuple": [1, 2]}
    monkeypatch.setattr(indexing, "MAX_RECORD_BYTES", 64)
    assert len(dump("a" * 62)) == 64
    with pytest.raises(PackageHTMLIndexLimitError):
        dump("a" * 63)
    with pytest.raises(PackageHTMLIndexLimitError):
        load(b" " * 65)


def _nested(depth):
    value = 1
    for _ in range(depth):
        value = [value]
    return value


def test_small_records_encode_as_the_checked_encoder_does():
    shared = {"same": [1]}
    values = [
        None, True, False, 0, -12, 2**1000, 1.0, -0.0, 1e300, 5e-324, "", "한글🙂\ud800\x00\u2028</script>\\\"",
        [], {}, (), [[], {}, ()], {"": None, "키\udfff": (1, (2.5, "x"))}, [shared, shared], _nested(128),
        "x" * 10_000, [0] * 70_000, ["y" * 5_000] * 300, 2**1025,
    ]
    for value in values:
        assert dump(value) == indexing._dump_checked(value)
        assert load(dump(value)) == json.loads(json.dumps(value))
    assert not indexing._is_small_record(values[-1]) and not indexing._is_small_record(values[-2])
    for value in (_nested(129), [{"deep": _nested(127)}]):
        with pytest.raises(PackageHTMLIndexError, match="nesting"):
            dump(value)
        with pytest.raises(PackageHTMLIndexError, match="nesting"):
            load(json.dumps(value).encode())


def test_reads_check_the_open_file_and_the_end_checks_its_folders(monkeypatch):
    with HTMLIndex() as index:
        index.execute("CREATE TABLE numbers (n INTEGER)").close()
        index.execute("INSERT INTO numbers VALUES (1),(2)").close()
        index.finish()
        folders = []
        original = indexing._directory_identity
        monkeypatch.setattr(indexing, "_directory_identity", lambda path: folders.append(path) or original(path))
        for _ in range(100):
            assert list(index.rows("SELECT n FROM numbers ORDER BY n")) == [(1,), (2,)]
        assert folders == []
        index.validate()
        assert folders == [path for path, _identity in index.pins]


def test_sqlite_page_quota_fails_closed_and_cleans_owned_files(tmp_path):
    with HTMLIndex(max_bytes=12_288) as index:
        index.execute("CREATE TABLE payloads (value BLOB)").close()
        with pytest.raises(PackageHTMLIndexLimitError):
            index.execute("INSERT INTO payloads VALUES (?)", (b"x" * 32_768,))
        assert index.path.stat().st_size <= index.limit
    assert not list(tmp_path.iterdir())


def test_cursors_close_on_early_output_exit_and_projector_cancellation(monkeypatch):
    with HTMLIndex() as index:
        index.execute("CREATE TABLE numbers (n INTEGER)").close()
        for number in range(40):
            index.execute("INSERT INTO numbers VALUES (?)", (number,)).close()
        index.finish()
        checks = []
        original = index._check

        def checked():
            checks.append(True)
            original()

        monkeypatch.setattr(index, "_check", checked)
        assert len(list(index.rows("SELECT n FROM numbers ORDER BY n"))) == 40
        assert len(checks) <= 3, "physical checks belong at cursor boundaries, not every row"
        rows = index.rows("SELECT n FROM numbers ORDER BY n")
        assert next(rows) == (0,)
        assert len(index._cursors) == 1
        rows.close()
        assert not index._cursors

        def cancelled(_row):
            raise asyncio.CancelledError("projection cancelled")

        values = iter(index.array("SELECT n FROM numbers", project=cancelled))
        with pytest.raises(asyncio.CancelledError):
            next(values)
        assert not index._cursors


def test_collation_preserves_python_order_and_original_comparator_errors():
    with HTMLIndex() as index:
        index.execute("CREATE TABLE labels (value TEXT)").close()
        for value in (10, 2, 1):
            index.execute("INSERT INTO labels VALUES (?)", (str(value),)).close()
        index.collation("numeric", lambda left, right: (int(left) > int(right)) - (int(left) < int(right)))
        assert [row[0] for row in index.rows("SELECT value FROM labels ORDER BY value COLLATE numeric")] == [
            "1", "2", "10",
        ]
        failure = TypeError("incompatible derivation keys")

        def invalid(_left, _right):
            raise failure

        index.collation("invalid", invalid)
        with pytest.raises(TypeError) as caught:
            list(index.rows("SELECT value FROM labels ORDER BY value COLLATE invalid"))
        assert caught.value is failure
        assert not index._cursors


def test_changed_sealed_metadata_is_detected_at_output_boundary_and_preserved():
    index = HTMLIndex()
    index.execute("CREATE TABLE numbers (n INTEGER)").close()
    index.execute("INSERT INTO numbers VALUES (1),(2)").close()
    index.finish()
    rows = index.rows("SELECT n FROM numbers ORDER BY n")
    assert next(rows) == (1,)
    path, directory, descriptor = index.path, index.directory, index.descriptor
    metadata = path.stat()
    os.utime(path, ns=(metadata.st_atime_ns, metadata.st_mtime_ns + 1_000_000_000))
    with pytest.raises(PackageHTMLIndexError, match="changed"):
        list(rows)
    assert not index._cursors
    with pytest.raises(PackageHTMLIndexError, match="changed"):
        index.close()
    assert path.exists() and index.closed
    with pytest.raises(OSError):
        os.fstat(descriptor)
    path.unlink()
    directory.rmdir()


def test_cleanup_closes_original_descriptor_without_unlinking_foreign_identity(tmp_path):
    index = HTMLIndex()
    index.execute("CREATE TABLE owned (n INTEGER)").close()
    original, directory, descriptor = index.path, index.directory, index.descriptor
    foreign = tmp_path / "foreign.sqlite3"
    foreign.write_bytes(b"keep foreign contents")
    index.path = foreign
    with pytest.raises(PackageHTMLIndexError):
        index._check()
    with pytest.raises(PackageHTMLIndexError):
        index.close()
    assert index.closed and foreign.read_bytes() == b"keep foreign contents"
    assert original.exists()
    with pytest.raises(OSError):
        os.fstat(descriptor)
    original.unlink()
    directory.rmdir()
    index.close()
