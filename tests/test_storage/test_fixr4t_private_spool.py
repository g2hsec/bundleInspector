"""FIX-R4T S-5: report spools live in the configured private work area, and a killed command's
spools are removed when the next command configures that area."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from bundleInspector.reporter.fragment_spool import FragmentSpool
from bundleInspector.reporter.package_html_index import HTMLIndex
from bundleInspector.storage import private_spool
from bundleInspector.storage.atomic import _lock_file, _unlock_file


@pytest.fixture(autouse=True)
def _released():
    private_spool.release()
    yield
    private_spool.release()


def _orphan(root: Path, name: str, files: dict[str, bytes]) -> Path:
    owner = root / name
    owner.mkdir(parents=True)
    (owner / ".lock").write_bytes(b"")
    for relative, data in files.items():
        path = owner / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
    return owner


def test_spools_are_created_inside_the_configured_work_area(tmp_path) -> None:
    owner = private_spool.configure(tmp_path / "cache")

    assert owner.parent == (tmp_path / "cache" / private_spool.SPOOL_ROOT_NAME).resolve()
    assert private_spool.spool_parent() == owner
    with HTMLIndex() as index:
        assert index.directory is not None and index.directory.parent == owner.resolve()
    spool = FragmentSpool()
    try:
        spool.append({"value": "s5"})
        assert spool._directory is not None and spool._directory.parent == owner.resolve()
    finally:
        spool.close()
    # Closed spools remove their files; the owner directory goes when the command ends.
    assert [path.name for path in owner.iterdir()] == [".lock"]
    private_spool.release()
    assert not owner.exists()
    assert private_spool.spool_parent() != owner


def test_configuration_removes_dead_owners_and_keeps_live_ones(tmp_path) -> None:
    root = tmp_path / "cache" / private_spool.SPOOL_ROOT_NAME
    dead = _orphan(root, "owner-1-dead", {
        "bundleinspector-command-x/.report-records-a.tmp": b"ciphertext",
        "bundleinspector-sarif-y/index-b.sqlite3": b"rows",
    })
    live = _orphan(root, "owner-2-live", {"bundleinspector-html-z/index-c.sqlite3": b"rows"})
    unrelated = root / "not-an-owner"
    unrelated.mkdir()
    handle = open(live / ".lock", "a+b")
    try:
        _lock_file(handle, blocking=False)
        owner = private_spool.configure(tmp_path / "cache")
    finally:
        _unlock_file(handle)
        handle.close()

    assert not dead.exists()
    assert (live / "bundleinspector-html-z" / "index-c.sqlite3").read_bytes() == b"rows"
    assert unrelated.is_dir() and owner.is_dir()
    # The live owner's process has gone now: the next configuration removes it.
    private_spool.release()
    private_spool.configure(tmp_path / "cache")
    assert not live.exists()


def test_an_orphan_holding_a_link_is_left_untouched(tmp_path) -> None:
    root = tmp_path / "cache" / private_spool.SPOOL_ROOT_NAME
    target = tmp_path / "elsewhere"
    target.mkdir()
    (target / "keep.txt").write_text("keep", encoding="utf-8")
    orphan = _orphan(root, "owner-3-link", {})
    if os.name == "nt":
        import _winapi

        # A directory junction (a reparse point; needs no privilege, unlike a symbolic link).
        _winapi.CreateJunction(str(target), str(orphan / "link"))
    else:
        (orphan / "link").symlink_to(target, target_is_directory=True)

    private_spool.configure(tmp_path / "cache")

    assert orphan.exists() and (target / "keep.txt").read_text(encoding="utf-8") == "keep"


def test_orphan_removal_is_bounded_in_depth(tmp_path) -> None:
    root = tmp_path / "cache" / private_spool.SPOOL_ROOT_NAME
    deep = _orphan(root, "owner-4-deep", {"a/b/c/d/e/f.tmp": b"x"})

    assert private_spool.remove_orphans(root) == 0
    assert deep.exists()


def test_unconfigured_spools_keep_the_os_temporary_directory() -> None:
    import tempfile

    assert private_spool.spool_parent() == Path(tempfile.gettempdir()).resolve(strict=True)


def test_reconfiguring_the_same_area_is_idempotent(tmp_path) -> None:
    first = private_spool.configure(tmp_path / "cache")
    assert private_spool.configure(tmp_path / "cache") == first
    other = private_spool.configure(tmp_path / "other")
    assert other != first and not first.exists()
