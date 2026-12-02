"""Replay the comparison harness's byte-preserving local-file input adapter.

Only a fresh private staging directory is written. This verifies staging bytes
and names; it does not execute a tool or attest how a vendor consumed its input.
"""

from __future__ import annotations

import hashlib
import re
import tempfile
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Annotated, Literal

from pydantic import Field, StrictStr

from bundleInspector.validation.tool_comparison import Code, Digest, NonnegativeInt, _ClosedModel

LOCAL_FILES_IDENTITY_ADAPTER = "local-files-identity-v1"
MAX_INPUT_FILES = 256
MAX_INPUT_FILE_BYTES = 64 * 1024 * 1024
MAX_INPUT_TOTAL_BYTES = 256 * 1024 * 1024
_COMPONENT = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_. -]{0,119}\Z")
_RESERVED = frozenset({"con", "prn", "aux", "nul"} | {
    f"{prefix}{number}" for prefix in ("com", "lpt") for number in range(1, 10)
})


class InputAdapterFixtureCaseV1(_ClosedModel):
    sample_id: Code
    expected_files_sha256: Digest


class InputAdapterFixturesV1(_ClosedModel):
    schema_revision: Literal["comparison-input-adapter-fixtures-v1"]
    adapter_revision: Code
    tool_revision: Code
    input_manifest_sha256: Digest
    cases: Annotated[tuple[InputAdapterFixtureCaseV1, ...], Field(min_length=1, max_length=64)]


class ReplayedInputFileV1(_ClosedModel):
    filename: StrictStr
    sha256: Digest
    byte_count: NonnegativeInt


def input_adapter_implementation_sha256() -> str:
    return hashlib.sha256(Path(__file__).read_bytes()).hexdigest()


def _portable_files(sources: Mapping[str, str]) -> tuple[str, ...]:
    if not 1 <= len(sources) <= MAX_INPUT_FILES:
        raise ValueError("input_adapter_file_count_invalid")
    if any(type(name) is not str for name in sources):
        raise ValueError("input_adapter_filename_not_portable")
    names = tuple(sorted(sources))
    prefixes: dict[str, str] = {}
    leaves = set()
    for name in names:
        if type(name) is not str or len(name) > 240:
            raise ValueError("input_adapter_filename_not_portable")
        parts = name.split("/")
        if any(
            not _COMPONENT.fullmatch(part) or part.endswith((".", " "))
            or part.split(".", 1)[0].lower() in _RESERVED
            for part in parts
        ):
            raise ValueError("input_adapter_filename_not_portable")
        for index in range(1, len(parts) + 1):
            prefix = "/".join(parts[:index])
            alias = prefix.lower()
            if prefixes.setdefault(alias, prefix) != prefix or (index < len(parts) and alias in leaves):
                raise ValueError("input_adapter_filename_alias")
        leaf = name.lower()
        if leaf in leaves:
            raise ValueError("input_adapter_filename_alias")
        leaves.add(leaf)
        if type(sources[name]) is not str or not re.fullmatch(r"[0-9a-f]{64}", sources[name]):
            raise ValueError("input_adapter_source_digest_invalid")
    return names


def replay_local_files(
    sources: Mapping[str, str],
    read_source: Callable[[str], bytes],
    *,
    scratch_root: Path | None = None,
) -> tuple[ReplayedInputFileV1, ...]:
    """Write/read exact frozen bytes, with no decoding, path remapping or tool run.

    Filenames are portable relative paths, never URLs, absolute paths or glob
    patterns. The returned filenames are logical identifiers, not scratch paths.
    The caller emits only digests/counts if it needs a source-free receipt.
    """
    names = _portable_files(sources)
    records = []
    total = 0
    with tempfile.TemporaryDirectory(prefix="bundleinspector-input-", dir=scratch_root) as directory:
        root = Path(directory)
        for name in names:
            source = read_source(sources[name])
            if type(source) is not bytes or len(source) > MAX_INPUT_FILE_BYTES:
                raise ValueError("input_adapter_source_size_invalid")
            total += len(source)
            if total > MAX_INPUT_TOTAL_BYTES:
                raise ValueError("input_adapter_total_size_limit")
            if hashlib.sha256(source).hexdigest() != sources[name]:
                raise ValueError("input_adapter_source_digest_mismatch")
            path = root.joinpath(*name.split("/"))
            path.parent.mkdir(parents=True, exist_ok=True)
            with path.open("xb") as target:
                if target.write(source) != len(source):
                    raise ValueError("input_adapter_incomplete_write")
            del source
            actual = hashlib.sha256()
            length = 0
            with path.open("rb") as staged:
                while chunk := staged.read(65536):
                    length += len(chunk)
                    if length > MAX_INPUT_FILE_BYTES:
                        raise ValueError("input_adapter_staged_size_invalid")
                    actual.update(chunk)
            if actual.hexdigest() != sources[name]:
                raise ValueError("input_adapter_staged_digest_mismatch")
            records.append(ReplayedInputFileV1(filename=name, sha256=actual.hexdigest(), byte_count=length))
    return tuple(records)
