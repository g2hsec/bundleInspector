"""Durability, tamper detection, and exclusive ownership for the disclosure ledger."""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path, PurePosixPath

import pytest

from bundleInspector.mcp_server.privileged import (
    disclosure_journal as journal_module,
)
from bundleInspector.mcp_server.privileged.disclosure_journal import (
    DisclosureJournal,
    DisclosureJournalLeaseError,
    JournalTamperError,
    LedgerState,
)

KEY = b"disclosure-ledger-sealing-key-32b!!!"
ALT_KEY = b"a-totally-different-32-byte-key!!!!!!"


def _journal(tmp_path, *, key: bytes = KEY) -> DisclosureJournal:
    return DisclosureJournal(path=tmp_path / "ledger.seal", key=key)


def _subprocess_env() -> dict[str, str]:
    env = os.environ.copy()
    source_root = Path(__file__).resolve().parents[2] / "src"
    env["PYTHONPATH"] = str(source_root) + os.pathsep + env.get("PYTHONPATH", "")
    return env


def _lease_path(path: Path) -> Path:
    return path.with_name(f"{path.name}.lease")


def test_short_key_is_rejected(tmp_path) -> None:
    with pytest.raises(ValueError, match="at least 32 bytes"):
        DisclosureJournal(path=tmp_path / "ledger.seal", key=b"short")


def test_two_live_journals_for_the_same_state_are_rejected_nonblocking(tmp_path) -> None:
    first = _journal(tmp_path)
    try:
        with pytest.raises(
            DisclosureJournalLeaseError,
            match="source-disclosure state is already active",
        ):
            _journal(tmp_path)
    finally:
        first.close()


def test_explicit_close_is_idempotent_and_releases_the_lease(tmp_path) -> None:
    # Windows local volumes and WSL native filesystems remain supported controls.
    assert not journal_module._lease_filesystem_is_unsupported(tmp_path)
    first = _journal(tmp_path)
    first.close()
    first.close()
    with _journal(tmp_path) as second:
        assert second.load() == LedgerState()
    with _journal(tmp_path) as third:
        assert third.load() == LedgerState()


def test_closed_journal_fails_closed(tmp_path) -> None:
    journal = _journal(tmp_path)
    journal.close()
    with pytest.raises(DisclosureJournalLeaseError, match="is closed"):
        journal.load()
    with pytest.raises(DisclosureJournalLeaseError, match="is closed"):
        journal.persist({}, {})


def test_live_parent_lease_rejects_an_actual_subprocess(tmp_path) -> None:
    path = tmp_path / "ledger.seal"
    parent = DisclosureJournal(path=path, key=KEY)
    code = (
        "from pathlib import Path\n"
        "from bundleInspector.mcp_server.privileged.disclosure_journal import "
        "DisclosureJournal, DisclosureJournalLeaseError\n"
        f"path = Path({str(path)!r})\n"
        f"key = {KEY!r}\n"
        "try:\n"
        "    journal = DisclosureJournal(path=path, key=key)\n"
        "except DisclosureJournalLeaseError as exc:\n"
        "    print(type(exc).__name__ + ':' + str(exc))\n"
        "    raise SystemExit(23)\n"
        "else:\n"
        "    journal.close()\n"
        "    raise SystemExit(0)\n"
    )
    try:
        result = subprocess.run(
            [sys.executable, "-c", code],
            capture_output=True,
            text=True,
            env=_subprocess_env(),
            timeout=30,
            check=False,
        )
    finally:
        parent.close()
    assert result.returncode == 23
    assert result.stdout.strip() == (
        "DisclosureJournalLeaseError:"
        "source-disclosure state is already active"
    )
    assert result.stderr == ""
    assert str(tmp_path) not in result.stdout
    assert KEY.decode("ascii") not in result.stdout


def test_process_termination_releases_the_lease(tmp_path) -> None:
    path = tmp_path / "ledger.seal"
    code = (
        "import os\n"
        "from pathlib import Path\n"
        "from bundleInspector.mcp_server.privileged.disclosure_journal import DisclosureJournal\n"
        f"journal = DisclosureJournal(path=Path({str(path)!r}), key={KEY!r})\n"
        "print('READY', flush=True)\n"
        "input()\n"
        "os._exit(0)\n"
    )
    process = subprocess.Popen(
        [sys.executable, "-c", code],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env=_subprocess_env(),
    )
    try:
        assert process.stdout is not None
        assert process.stdout.readline().strip() == "READY"
        with pytest.raises(DisclosureJournalLeaseError):
            DisclosureJournal(path=path, key=KEY)
    finally:
        # A Windows venv executable can be a launcher for the real interpreter.
        # Terminating only that launcher closes stdin in the child and causes
        # normal exception cleanup, which does not exercise abrupt lease loss.
        _stdout, stderr = process.communicate(input="exit\n", timeout=30)
    assert process.returncode is not None
    assert stderr == ""
    with DisclosureJournal(path=path, key=KEY):
        pass


def test_wsl_mountinfo_uses_longest_decoded_mount_and_fails_closed_on_ambiguity(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    mountinfo = (
        b"1 0 8:1 / / rw - ext4 /dev/root rw\n"
        b"2 1 0:100 / /mnt/shared\\040drive rw - 9p C:\\134 rw\n"
    )
    monkeypatch.setattr(
        journal_module,
        "_read_mountinfo_bytes",
        lambda: mountinfo,
    )
    shared = PurePosixPath("/mnt/shared drive/project")
    native = PurePosixPath("/home/alice/project")
    assert journal_module._mount_filesystem_type(shared) == "9p"
    assert journal_module._wsl_path_is_unsupported(shared)
    assert journal_module._mount_filesystem_type(native) == "ext4"
    assert not journal_module._wsl_path_is_unsupported(native)

    ambiguous = mountinfo + (
        b"3 1 0:101 / /mnt/shared\\040drive rw - ext4 /dev/other rw\n"
    )
    monkeypatch.setattr(
        journal_module,
        "_read_mountinfo_bytes",
        lambda: ambiguous,
    )
    assert journal_module._mount_filesystem_type(shared) is None
    assert journal_module._wsl_path_is_unsupported(shared)
    monkeypatch.setattr(journal_module, "_read_mountinfo_bytes", lambda: None)
    assert journal_module._wsl_path_is_unsupported(native)


def test_windows_parent_rejects_actual_wsl_drvfs_peer_when_available(tmp_path) -> None:
    if os.name != "nt" or shutil.which("wsl.exe") is None:
        assert journal_module._decode_mountinfo_field(
            b"/mnt/c/shared\\040dir"
        ) == b"/mnt/c/shared dir"
        return

    interpreter = "/tmp/bundleinspector-perf-venv/bin/python"
    probe = subprocess.run(
        [
            "wsl.exe",
            "-d",
            "kali-linux",
            "--",
            interpreter,
            "-c",
            "import cryptography",
        ],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    if probe.returncode != 0:
        assert journal_module._decode_mountinfo_field(
            b"/mnt/c/shared\\040dir"
        ) == b"/mnt/c/shared dir"
        return

    path = tmp_path / "ledger.seal"
    source_root = Path(__file__).resolve().parents[2] / "src"

    def wslpath(value: Path) -> str:
        converted = subprocess.run(
            [
                "wsl.exe",
                "-d",
                "kali-linux",
                "--",
                "wslpath",
                "-a",
                "-u",
                str(value).replace("\\", "/"),
            ],
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        assert converted.returncode == 0
        return converted.stdout.strip()

    code = (
        "import sys\n"
        "from pathlib import Path\n"
        "sys.path.insert(0, sys.argv[2])\n"
        "from bundleInspector.mcp_server.privileged.disclosure_journal import "
        "DisclosureJournal, DisclosureJournalLeaseError\n"
        "try:\n"
        f"    DisclosureJournal(path=Path(sys.argv[1]), key={KEY!r})\n"
        "except DisclosureJournalLeaseError as exc:\n"
        "    print(type(exc).__name__ + ':' + str(exc))\n"
        "    raise SystemExit(24)\n"
        "raise SystemExit(0)\n"
    )
    with DisclosureJournal(path=path, key=KEY) as parent:
        result = subprocess.run(
            [
                "wsl.exe",
                "-d",
                "kali-linux",
                "--",
                interpreter,
                "-c",
                code,
                wslpath(path),
                wslpath(source_root),
            ],
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        assert parent.load() == LedgerState()

    assert result.returncode == 24
    assert result.stdout.strip() == (
        "DisclosureJournalLeaseError:"
        "source-disclosure state lease is unavailable"
    )
    assert result.stderr == ""
    assert str(tmp_path) not in result.stdout
    with DisclosureJournal(path=path, key=KEY):
        pass


def test_unsafe_existing_lease_directory_fails_closed_without_path_disclosure(tmp_path) -> None:
    path = tmp_path / "ledger.seal"
    _lease_path(path).mkdir()
    with pytest.raises(DisclosureJournalLeaseError) as exc_info:
        DisclosureJournal(path=path, key=KEY)
    message = str(exc_info.value)
    assert "source-disclosure state lease is unavailable" in message
    assert str(tmp_path) not in message


def test_unsafe_existing_lease_hardlink_fails_closed_without_touching_target(tmp_path) -> None:
    path = tmp_path / "ledger.seal"
    outside = tmp_path / "outside"
    outside.write_bytes(b"attacker-controlled")
    os.link(outside, _lease_path(path))
    with pytest.raises(DisclosureJournalLeaseError) as exc_info:
        DisclosureJournal(path=path, key=KEY)
    assert str(tmp_path) not in str(exc_info.value)
    assert outside.read_bytes() == b"attacker-controlled"


def test_missing_file_loads_empty(tmp_path) -> None:
    with _journal(tmp_path) as journal:
        state = journal.load()
        assert state.committed == {} and state.totals == {}


def test_round_trips_committed_state(tmp_path) -> None:
    committed = {
        ("alice", "hashA"): [(0, 100), (200, 250)],
        ("alice", "hashB"): [(10, 20)],
    }
    totals = {("alice", "hashA"): 5000, ("alice", "hashB"): 400}
    with _journal(tmp_path) as journal:
        journal.persist(committed, totals)
        restored = journal.load()
        assert restored.committed == committed
        assert restored.totals == totals


def test_empty_intervals_are_dropped_on_encode(tmp_path) -> None:
    with _journal(tmp_path) as journal:
        journal.persist(
            {("alice", "h"): [(5, 5), (10, 30)]},
            {("alice", "h"): 300},
        )
        restored = journal.load()
        assert restored.committed == {
            ("alice", "h"): [(10, 30)]
        }  # the empty (5,5) span is not persisted


def test_tampered_ciphertext_fails_closed(tmp_path) -> None:
    with _journal(tmp_path) as journal:
        journal.persist({("alice", "h"): [(0, 50)]}, {("alice", "h"): 1000})
        path = tmp_path / "ledger.seal"
        blob = bytearray(path.read_bytes())
        blob[-1] ^= 0xFF  # flip a ciphertext/tag byte
        path.write_bytes(bytes(blob))
        with pytest.raises(JournalTamperError):
            journal.load()


def test_wrong_key_fails_closed(tmp_path) -> None:
    with _journal(tmp_path, key=KEY) as journal:
        journal.persist({("alice", "h"): [(0, 50)]}, {})
    with pytest.raises(JournalTamperError):
        with _journal(tmp_path, key=ALT_KEY) as journal:
            journal.load()


def test_non_seal_bytes_fail_closed(tmp_path) -> None:
    path = tmp_path / "ledger.seal"
    path.write_bytes(b"not a sealed ledger at all")
    with pytest.raises(JournalTamperError):
        with DisclosureJournal(path=path, key=KEY) as journal:
            journal.load()


def test_ledger_state_defaults_are_independent() -> None:
    a, b = LedgerState(), LedgerState()
    a.committed[("x", "y")] = [(0, 1)]
    assert b.committed == {}  # field(default_factory) — not a shared mutable default
