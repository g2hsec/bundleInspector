"""Local staging preserves source bytes and never follows supplied paths."""

import hashlib
from pathlib import Path

import pytest

from bundleInspector.validation import tool_input_adapters as adapters


def _sources(files):
    bodies = {hashlib.sha256(body).hexdigest(): body for body in files.values()}
    return {name: hashlib.sha256(body).hexdigest() for name, body in files.items()}, bodies


def test_binary_staging_preserves_bom_newlines_invalid_utf8_and_empty_files(tmp_path):
    files = {"z.js": b"", "assets/a.js": b"\xef\xbb\xbfconst x='\xff';\r\n\x00\n" * 5000}
    sources, bodies = _sources(files)
    records = adapters.replay_local_files(sources, bodies.__getitem__, scratch_root=tmp_path)
    assert [record.model_dump() for record in records] == [
        {"filename": name, "sha256": sources[name], "byte_count": len(files[name])}
        for name in sorted(files)
    ]
    assert list(tmp_path.iterdir()) == []


@pytest.mark.parametrize("filename", [
    "../outside.js", "./input.js", "/input.js", "C:/input.js", "a\\b.js",
    "http://example.invalid/a.js", "file:///input.js", "a//b.js", "a/*.js",
    "NUL.js", "COM1", "a.js.", "a.js ", "-option.js", "é.js",
])
def test_ambiguous_absolute_uri_and_unsafe_names_are_rejected_before_staging(tmp_path, filename):
    sources, bodies = _sources({filename: b"source"})
    with pytest.raises(ValueError, match="input_adapter_filename_not_portable"):
        adapters.replay_local_files(sources, bodies.__getitem__, scratch_root=tmp_path)
    assert list(tmp_path.iterdir()) == []


@pytest.mark.parametrize("names", [
    ("A.js", "a.js"), ("Assets/a.js", "assets/b.js"), ("assets", "assets/a.js"),
])
def test_portable_files_cannot_alias_or_replace_parent_directories(tmp_path, names):
    sources, bodies = _sources(dict.fromkeys(names, b"source"))
    with pytest.raises(ValueError, match="input_adapter_filename_alias"):
        adapters.replay_local_files(sources, bodies.__getitem__, scratch_root=tmp_path)
    assert list(tmp_path.iterdir()) == []


@pytest.mark.parametrize("fault", ["source_digest", "source_exception", "source_limit", "total_limit", "readback"])
def test_failed_replay_cleans_only_its_private_staging_directory(tmp_path, monkeypatch, fault):
    files = {"a.js": b"first source", "b.js": b"second source"}
    sources, bodies = _sources(files)
    sentinel = tmp_path / "retain.txt"
    sentinel.write_bytes(b"unrelated")

    def read_source(digest):
        if digest == sources["b.js"]:
            if fault == "source_digest":
                return b"changed source"
            if fault == "source_exception":
                raise RuntimeError("source unavailable")
        return bodies[digest]

    if fault == "source_limit":
        monkeypatch.setattr(adapters, "MAX_INPUT_FILE_BYTES", len(files["a.js"]))
    elif fault == "total_limit":
        monkeypatch.setattr(adapters, "MAX_INPUT_TOTAL_BYTES", len(files["a.js"]))
    elif fault == "readback":
        original = Path.open

        def open_file(path, mode="r", *args, **kwargs):
            if mode == "rb" and path.name == "b.js":
                path.write_bytes(b"modified after staging")
            return original(path, mode, *args, **kwargs)

        monkeypatch.setattr(Path, "open", open_file)
    with pytest.raises((ValueError, RuntimeError)):
        adapters.replay_local_files(sources, read_source, scratch_root=tmp_path)
    assert list(tmp_path.iterdir()) == [sentinel]
    assert sentinel.read_bytes() == b"unrelated"


def test_implementation_identity_hashes_actual_adapter_module():
    assert adapters.input_adapter_implementation_sha256() == hashlib.sha256(
        Path(adapters.__file__).read_bytes(),
    ).hexdigest()
