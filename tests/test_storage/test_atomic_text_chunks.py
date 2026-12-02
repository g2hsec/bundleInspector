"""Incremental output shares the existing no-link/atomic publication boundary."""

import errno
import os
import threading
from concurrent.futures import ThreadPoolExecutor

import pytest

from bundleInspector.storage import atomic


@pytest.mark.parametrize("chunks", [[], [""], ["한글", "🙂", "\n"], ["x" * 100_000, "끝"]])
def test_exact_utf8_and_no_persistent_sidecar(tmp_path, chunks):
    path = tmp_path / "output.json"
    atomic.atomic_publish_text_chunks(path, iter(chunks))
    assert path.read_bytes() == "".join(chunks).encode()
    assert sorted(p.name for p in tmp_path.iterdir()) == ["output.json"]


@pytest.mark.parametrize("failure", [ValueError("fixture"), KeyboardInterrupt(), MemoryError()])
def test_iteration_failure_preserves_old_output_and_exact_exception(tmp_path, failure):
    path = tmp_path / "output.json"
    path.write_text("previous", encoding="utf-8")
    prepared = []

    def chunks():
        yield "new" * 50_000
        raise failure

    with pytest.raises(type(failure)) as caught:
        atomic.atomic_publish_text_chunks(path, chunks(), on_prepared=lambda: prepared.append(True))
    assert caught.value is failure
    assert path.read_text() == "previous"
    assert prepared == []
    assert not list(tmp_path.glob("*.tmp"))


@pytest.mark.parametrize("chunk", [b"bytes", 1, None, "\ud800"])
def test_invalid_fragment_never_replaces_previous_output(tmp_path, chunk):
    path = tmp_path / "output.json"
    path.write_text("previous", encoding="utf-8")
    with pytest.raises((TypeError, UnicodeEncodeError)):
        atomic.atomic_publish_text_chunks(path, ["prefix", chunk])
    assert path.read_text() == "previous"
    assert not list(tmp_path.glob("*.tmp"))


def test_encoding_and_write_buffer_are_bounded(tmp_path, monkeypatch):
    writes = []
    events = []

    class Handle:
        def write(self, data):
            assert len(data) <= 64 * 1024
            writes.append(len(data))
            events.append("write")

    def replace(_path, writer):
        writer(Handle())
        events.append("replace")

    monkeypatch.setattr(atomic, "_replace_with_writer", replace)
    content = "한🙂" * 100_000
    atomic.atomic_publish_text_chunks(
        tmp_path / "out", [content], on_prepared=lambda: events.append("prepared"),
    )
    assert sum(writes) == len(content.encode())
    assert events[-2:] == ["prepared", "replace"]


@pytest.mark.parametrize("stage", ["prepared", "replace", "postcommit"])
def test_faults_keep_existing_commit_semantics(tmp_path, monkeypatch, stage):
    path = tmp_path / "output.json"
    path.write_text("previous", encoding="utf-8")
    failure = OSError("fixture failure")

    def fail(*_args):
        raise failure

    if stage != "prepared":
        monkeypatch.setattr(atomic, "_replace_path" if stage == "replace"
                            else "_fsync_parent_directory", fail)
    with pytest.raises(atomic.AtomicCommitError if stage == "postcommit" else OSError) as caught:
        atomic.atomic_publish_text_chunks(
            path, ["complete", " new output"], on_prepared=fail if stage == "prepared" else None,
        )
    if stage == "postcommit":
        assert caught.value.cause is failure
        assert path.read_text() == "complete new output"
    else:
        assert caught.value is failure
        assert path.read_text() == "previous"
    assert not list(tmp_path.glob("*.tmp"))


def test_hardlinked_target_is_rejected_without_touching_either_name(tmp_path):
    source = tmp_path / "source.json"
    source.write_text("previous", encoding="utf-8")
    target = tmp_path / "output.json"
    try:
        target.hardlink_to(source)
    except OSError:
        pytest.skip("hard links unavailable")
    with pytest.raises(atomic.UnsafePathError):
        atomic.atomic_publish_text_chunks(target, ["new output"])
    assert source.read_text() == target.read_text() == "previous"


def test_concurrent_publishers_leave_one_whole_output(tmp_path):
    path = tmp_path / "output.json"
    ready = threading.Barrier(2, timeout=10)

    def publish(token):
        try:
            atomic.atomic_publish_text_chunks(path, (token for _ in range(500)), on_prepared=ready.wait)
        except atomic.AtomicCommitError as error:
            # A competing complete replacement can precede our identity check.
            # Preserve that existing warning instead of claiming both writers
            # must verify that their own inode is still the published one.
            assert isinstance(error.cause, atomic.UnsafePathError)
            assert "prepared temporary file" in str(error.cause)
            return False
        except PermissionError as error:
            # Unserialized Windows replacements may refuse one competing
            # MoveFileExW call. The producer must propagate that precommit
            # failure, not retry silently or claim a successful publication.
            assert os.name == "nt"
            assert error.winerror in (5, 32)
            assert error.filename == str(path)
            return False
        return True

    tokens = ["가", "🙂"]
    with ThreadPoolExecutor(max_workers=2) as pool:
        published = list(pool.map(publish, tokens))
    assert any(published)
    assert path.read_text(encoding="utf-8") in {
        token * 500 for token, succeeded in zip(tokens, published, strict=True) if succeeded
    }
    assert not list(tmp_path.glob("*.tmp"))


@pytest.mark.parametrize("winerror", [5, 32])
def test_windows_replace_denial_is_not_hidden_or_retried(tmp_path, monkeypatch, winerror):
    """Portable deterministic replay of the native precommit denial branch."""
    path = tmp_path / "output.json"
    path.write_bytes(b"previous complete publisher")
    failure = PermissionError(errno.EACCES, "fixture replacement denied", str(path))
    failure.winerror = winerror
    attempts = []

    def deny_replace(*_args):
        attempts.append(True)
        raise failure

    monkeypatch.setattr(atomic, "_replace_path", deny_replace)
    with pytest.raises(PermissionError) as caught:
        atomic.atomic_publish_text_chunks(path, ["replacement" * 50_000])
    assert caught.value is failure
    assert attempts == [True]
    assert path.read_bytes() == b"previous complete publisher"
    assert list(tmp_path.iterdir()) == [path]


def test_post_replace_identity_change_remains_an_explicit_commit_error(tmp_path, monkeypatch):
    path = tmp_path / "output.json"
    second = tmp_path / "second.json"
    second.write_bytes(b"another complete output")
    original = atomic._replace_path

    def replace_twice(source, destination):
        original(source, destination)
        original(second, destination)

    monkeypatch.setattr(atomic, "_replace_path", replace_twice)
    with pytest.raises(atomic.AtomicCommitError) as caught:
        atomic.atomic_publish_text_chunks(path, ["first", " output"])
    assert isinstance(caught.value.cause, atomic.UnsafePathError)
    assert "prepared temporary file" in str(caught.value.cause)
    assert path.read_bytes() == b"another complete output"
    assert list(tmp_path.iterdir()) == [path]
