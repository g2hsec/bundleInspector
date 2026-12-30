"""Durable encrypted raw finding pages, referenced by authenticated checkpoints.

Only declared native fields and verified redaction provenance cross this
boundary. Proof bytes never persist: an authenticated flag records whether the
exact encoded snapshot carried a valid process-local proof. The caller supplies
the existing checkpoint cipher; no key is stored here.

The file-level metadata every finding of a file carries (`core.asset_analyzer._FILE_METADATA_KEYS`:
its call graph, import tables, ...) is usually far larger than the finding. A page stores each
such value once, in a frame of its own, and its records refer to it; findings read from one page
share the decoded value, as the findings of one analysis do.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import secrets
import struct
import sys
import threading
from bisect import bisect_right
from collections import OrderedDict
from collections.abc import Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from typing import overload

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from pydantic import ValidationError

from bundleInspector.storage.atomic import (
    _lock_path,
    _read_existing_regular_bytes_bounded,
    atomic_file_transaction,
    ensure_safe_directory,
    safe_regular_file_stat,
)
from bundleInspector.storage.models import (
    ANALYSIS_FINDING_BLOCK_MAX_BYTES,
    ANALYSIS_FINDING_BLOCK_MAX_RECORDS,
    ANALYSIS_FINDING_JOURNAL_MAX_BLOCKS,
    ANALYSIS_FINDING_JOURNAL_MAX_BYTES,
    AnalysisFindingBlock,
    Finding,
)
from bundleInspector.storage.report_record_spool import (
    _ENUM_MEMBERS,
    _ENUMS,
    _FIELDS,
    _MODELS,
    MAX_RECORD_BYTES,
    SpoolLimitError,
    SpoolUnsupported,
    _Decoder,
    _directory_identity,
    _Encoder,
)

MAX_BLOCK_BYTES = ANALYSIS_FINDING_BLOCK_MAX_BYTES
MAX_JOURNAL_BYTES = ANALYSIS_FINDING_JOURNAL_MAX_BYTES
MAX_DIRECTORY_ENTRIES = ANALYSIS_FINDING_JOURNAL_MAX_BLOCKS + 64
_MAGIC = b"BI-AF\x03"
_CODEC_FINGERPRINT = hashlib.sha256(json.dumps(
    {
        "record": "native-finding-verified-redaction-flag/v2-page-values",
        "models": [(model.__name__, fields) for model, fields in zip(_MODELS, _FIELDS, strict=True)],
        "enums": [(enum.__name__, [(member.name, member.value) for member in members])
                  for enum, members in zip(_ENUMS, _ENUM_MEMBERS, strict=True)],
    }, separators=(",", ":"), ensure_ascii=True,
).encode("ascii")).digest()
_PAGE_PREFIX = _MAGIC + _CODEC_FINGERPRINT
_U32 = struct.Struct(">I")
_U64 = struct.Struct(">Q")
_HEADER_BYTES = len(_PAGE_PREFIX) + _U32.size
_FRAME_OVERHEAD = _U32.size + 12 + 16
_BLOCK_NAME = re.compile(r"[0-9a-f]{32}\.block\Z")
_TEMP_NAME = re.compile(r"[0-9a-f]{32}\.block\.[A-Za-z0-9_-]{1,64}\.tmp\Z")
_GENERATION_TEMP = re.compile(r"journal-generation\.[A-Za-z0-9_-]{1,64}\.tmp\Z")
_AAD_DOMAIN = b"bundleinspector.analysis-finding-journal.v2\0"
_PROOF_FIELD = "__bundleinspector_redaction_proof"
# The first byte of a frame: a finding without/with a verified redaction proof, or a page value.
_FINDING_FLAGS = (0, 1)
_PAGE_VALUE_FLAG = 2
# A record's reference to a page value (the codec has no such tag): the tag and the value's index.
_VALUE_REFERENCE = b"r"
# Correlation reads each row about twenty times. A decoded row takes some 9 KB, so the rows of an
# ordinary scan stay decoded in a few megabytes and those of a large one in about 40.
_READER_CACHE_MAX_RECORDS = 4096
_READER_CACHE_MAX_BYTES = 8 * 1024 * 1024
# Second reader level (see AnalysisFindingReader): compact row copies and the
# exact metadata value encodings they share. Both budgets count encoded bytes.
_READER_COMPACT_MAX_BYTES = 64 * 1024 * 1024
_READER_SHARED_MAX_BYTES = 32 * 1024 * 1024
_READER_SHARED_MIN_BYTES = 256
# The decoded forms of those shared encodings that one reader keeps alive, counted by
# their measured Python size (see `_decoded_size`). A decoded metadata table is about
# four to five times its encoding, and up to about eighteen times for the smallest codec
# values, so the encoded budget above cannot bound it (see `_DecodedSharedValues`).
_READER_DECODED_MAX_BYTES = 64 * 1024 * 1024
_SHARED_VALUE_TYPES = (dict, list, tuple, str, bytes)
_SHARED_LEAF_TYPES = (str, bytes, int, float, bool, type(None), datetime, timezone)
# The quotas a journal enforces (`AnalysisFindingLimitError.reason`,
# `AnalysisFindingDegradation.quota_dropped`): retained bytes of the directory or of one finding
# set (MAX_JOURNAL_BYTES), directory entries (MAX_DIRECTORY_ENTRIES), pages of one append, one
# finding set or a run's analysis findings (ANALYSIS_FINDING_JOURNAL_MAX_BLOCKS).
QUOTA_BYTES = "journal_byte_quota"
QUOTA_ENTRIES = "journal_entry_quota"
QUOTA_BLOCKS = "journal_block_quota"
_QUOTA_MESSAGES = {
    QUOTA_BYTES: "analysis finding journal byte quota exceeded",
    QUOTA_ENTRIES: "analysis finding journal entry quota exceeded",
    QUOTA_BLOCKS: "analysis finding block count exceeded",
}


class AnalysisFindingJournalError(ValueError):
    """The journal cannot preserve the requested raw finding sequence."""


class AnalysisFindingIntegrityError(AnalysisFindingJournalError):
    """A descriptor, immutable page or authenticated native record is invalid."""


class AnalysisFindingLimitError(AnalysisFindingJournalError):
    """A bounded page, descriptor set or retained journal quota was exceeded.

    ``reason`` names the quota (`QUOTA_BYTES`, `QUOTA_ENTRIES`, `QUOTA_BLOCKS`); it is ``None`` for a
    record larger than a page, which the record limit already prevents.
    """

    def __init__(self, message: str, *, reason: str | None = None) -> None:
        super().__init__(message)
        self.reason = reason


def _descriptors(blocks: Iterable[AnalysisFindingBlock]) -> tuple[AnalysisFindingBlock, ...]:
    result: list[AnalysisFindingBlock] = []
    total = 0
    for block in blocks:
        if type(block) is not AnalysisFindingBlock:
            raise AnalysisFindingIntegrityError("analysis finding block descriptor is invalid")
        try:
            checked = AnalysisFindingBlock.model_validate(block)
        except (TypeError, ValueError, ValidationError) as exc:
            raise AnalysisFindingIntegrityError("analysis finding block descriptor is invalid") from exc
        total += checked.size_bytes
        if total > MAX_JOURNAL_BYTES:
            raise AnalysisFindingLimitError("analysis finding descriptor quota exceeded", reason=QUOTA_BYTES)
        if len(result) >= ANALYSIS_FINDING_JOURNAL_MAX_BLOCKS:
            raise AnalysisFindingLimitError("analysis finding descriptor quota exceeded", reason=QUOTA_BLOCKS)
        result.append(checked)
    return tuple(result)


class _RecordDecoder(_Decoder):
    """The codec decoder of one record: a reference takes its value from the page's ``values``.

    Only a metadata value (depth 2) may be a reference. Every use of a page value whose owner
    keeps it is the same decoded object.
    """

    hook_depth = 2

    def __init__(self, data: bytes, values: Sequence[_SharedValue] = ()) -> None:
        super().__init__(data)
        self.values = values

    def value(self, depth: int = 0) -> object:
        if depth == 2 and self.data[self.offset:self.offset + 1] == _VALUE_REFERENCE:
            self.offset += 1
            index = self.integer(4)
            if index >= len(self.values):
                raise AnalysisFindingIntegrityError("analysis finding page value is missing")
            return self.values[index].value()
        return super().value(depth)


def _decode_record(
    plaintext: bytes, decoder_type: type[_RecordDecoder], values: Sequence[_SharedValue] = (),
) -> tuple[Finding, _RecordDecoder]:
    """Decode one authenticated record of a page with ``values``."""
    try:
        if not plaintext or plaintext[0] not in _FINDING_FLAGS:
            raise AnalysisFindingIntegrityError("analysis finding provenance flag is invalid")
        decoder = decoder_type(plaintext[1:], values)
        finding = decoder.value()
        if type(finding) is not Finding or decoder.offset != len(plaintext) - 1:
            raise AnalysisFindingIntegrityError("analysis finding record is invalid")
        if plaintext[0] == 1:
            from bundleInspector.reporter.redaction import _mark_finding_redaction_proof

            _mark_finding_redaction_proof(finding)
        return finding, decoder
    except (ValueError, TypeError, OverflowError, UnicodeError, struct.error) as exc:
        raise AnalysisFindingIntegrityError("analysis finding record cannot be decoded") from exc


class _SpanDecoder(_RecordDecoder):
    """The record decoder that also records where large second-level values lie.

    Second-level values are the members of the finding's container fields, for
    example each metadata value. Each one is decoded by a plain codec decoder at
    the same depth, so decoding, limits and validation are exactly ``_Decoder``'s.
    A reference to a page value has no span: the row already shares it.
    """

    def __init__(self, data: bytes, values: Sequence[_SharedValue] = ()) -> None:
        super().__init__(data, values)
        self.spans: dict[int, tuple[int, int]] = {}

    def value(self, depth: int = 0) -> object:
        if depth != 2 or self.data[self.offset:self.offset + 1] == _VALUE_REFERENCE:
            return super().value(depth)
        start = self.offset
        nested = _Decoder(self.data)
        nested.offset = start
        result = nested.value(depth)
        self.offset = nested.offset
        if (
            type(result) in _SHARED_VALUE_TYPES
            and self.offset - start >= _READER_SHARED_MIN_BYTES
        ):
            # The decoded object stays alive inside the finding, so its id is unique here.
            self.spans[id(result)] = (start, self.offset)
        return result


def _decoded_size(value: object) -> int:
    """The Python heap bytes one decoded shared value keeps alive, each object once.

    Shared values hold only dicts, lists, tuples and the leaves `_plain_shared_value`
    admits. Following the containers, and each datetime's zone with the offset and
    name that zone stores, reaches every object a decode creates for the value.
    """
    seen: set[int] = set()
    total = 0
    pending: list[object] = [value]
    while pending:
        item = pending.pop()
        identity = id(item)
        if identity in seen:
            continue
        seen.add(identity)
        total += sys.getsizeof(item)
        if isinstance(item, dict):
            pending.extend(item.keys())
            pending.extend(item.values())
        elif isinstance(item, (list, tuple)):
            pending.extend(item)
        elif isinstance(item, datetime):
            if item.tzinfo is not None:
                pending.append(item.tzinfo)
        elif isinstance(item, timezone):
            pending.append(item.utcoffset(None))
            pending.append(item.tzname(None))
    return total


class _SharedValue:
    """One exact metadata value encoding kept once by a reader.

    Its decoded form is kept, within a budget, by the owning reader's
    `_DecodedSharedValues`; an entry without an owner decodes on every use.
    """

    __slots__ = ("encoded", "_owner", "decoded_size")

    def __init__(self, encoded: bytes, owner: _DecodedSharedValues | None = None) -> None:
        self.encoded = encoded
        self._owner = owner
        # Set by the owner's first decode; every decode of these bytes has this size.
        self.decoded_size: int | None = None

    def decode(self) -> object:
        """A new exact decode of the encoding, owned by the caller."""
        decoder = _Decoder(self.encoded)
        value = decoder.value(2)
        if decoder.offset != len(self.encoded):
            raise AnalysisFindingIntegrityError("analysis finding shared value is invalid")
        return value

    def value(self) -> object:
        owner = self._owner
        return self.decode() if owner is None else owner.value(self)


class _DecodedSharedValues:
    """The decoded shared values one reader keeps, bounded by their measured size.

    A rebuilt row takes each shared value from here, so rows rebuilt while a value is
    kept share one decoded object, the identity the correlator's per-file merges rely
    on to read a file-level table once rather than once per finding.

    Correlation sweeps the same rows in the same order pass after pass, and a least
    recently used cache smaller than one sweep would lose every value before its next
    use. Values are therefore kept for the reader's lifetime while they fit in three
    quarters of `_READER_DECODED_MAX_BYTES` (the resident tier). Values that do not fit
    share the last quarter as a least recently used window, which keeps the tables of
    the file being swept. The values of the row being rebuilt are never evicted for one
    another, past the window budget if they must, so the next row of the same file
    reuses them. A dropped value is decoded again when a later rebuild needs it, and
    every decode is exact, so the budget changes only memory and time, never a row.
    """

    __slots__ = ("_resident", "_resident_bytes", "_window", "_window_bytes", "_row")

    def __init__(self) -> None:
        self._resident: dict[_SharedValue, object] = {}
        self._resident_bytes = 0
        self._window: OrderedDict[_SharedValue, tuple[object, int]] = OrderedDict()
        self._window_bytes = 0
        self._row: set[_SharedValue] = set()

    @property
    def held_bytes(self) -> int:
        return self._resident_bytes + self._window_bytes

    def start_row(self) -> None:
        """Begin a rebuild; the window values it takes stay until the next one begins."""
        self._row.clear()

    def value(self, entry: _SharedValue) -> object:
        if entry in self._resident:
            return self._resident[entry]
        kept = self._window.get(entry)
        if kept is not None:
            self._window.move_to_end(entry)
            self._row.add(entry)
            return kept[0]
        value = entry.decode()
        size = entry.decoded_size
        if size is None:
            size = entry.decoded_size = _decoded_size(value)
        window_budget = _READER_DECODED_MAX_BYTES // 4
        if self._resident_bytes + size <= _READER_DECODED_MAX_BYTES - window_budget:
            self._resident[entry] = value
            self._resident_bytes += size
            return value
        # Values the current row took were used last, so they are at the end.
        while self._window and self._window_bytes + size > window_budget:
            if next(iter(self._window)) in self._row:
                break
            _old_entry, (_old_value, old_size) = self._window.popitem(last=False)
            self._window_bytes -= old_size
            del _old_value
        self._window[entry] = (value, size)
        self._window_bytes += size
        self._row.add(entry)
        return value

    def transient_bytes(self) -> int:
        """Decoded bytes of the current row's shared values that this cache may drop.

        Those values stay alive through the row while a caller holds it. A value
        used twice is one object, since a rebuild never evicts its own values.
        """
        # Each was measured when the row obtained it.
        return sum(entry.decoded_size or 0 for entry in self._row)

    def clear(self) -> None:
        self._resident.clear()
        self._resident_bytes = 0
        self._window.clear()
        self._window_bytes = 0
        self._row.clear()


class _CompactRow:
    """An authenticated record whose shared metadata values were cut out of its encoding.

    ``substitutions`` lists, in encoding order, the offset in ``data`` where each
    removed metadata value started and the shared entry that replaces it. ``values``
    are the values of the record's page, which its references name.
    """

    __slots__ = ("flag", "data", "substitutions", "values")

    def __init__(
        self, flag: int, data: bytes, substitutions: tuple[tuple[int, _SharedValue], ...],
        values: Sequence[_SharedValue] = (),
    ) -> None:
        self.flag = flag
        self.data = data
        self.substitutions = substitutions
        self.values = values


class _CompactDecoder(_RecordDecoder):
    """Decode a compact row: each removed metadata value comes from its shared entry.

    A removed value's offset is the position where the metadata dictionary
    decodes that value. Its key ends there, the next key starts there, and every
    other second-level member is decoded before or after the metadata, so the
    in-order substitution cannot be taken by any other value.
    """

    def __init__(self, row: _CompactRow) -> None:
        super().__init__(row.data, row.values)
        self.substitutions = row.substitutions
        self.substituted = 0

    def value(self, depth: int = 0) -> object:
        if depth != 2:
            return super().value(depth)
        position = self.substituted
        if (
            position < len(self.substitutions)
            and self.substitutions[position][0] == self.offset
        ):
            self.substituted = position + 1
            return self.substitutions[position][1].value()
        if self.data[self.offset:self.offset + 1] == _VALUE_REFERENCE:
            return super().value(depth)
        nested = _Decoder(self.data)
        nested.offset = self.offset
        result = nested.value(depth)
        self.offset = nested.offset
        return result


def _rebuild_record(row: _CompactRow) -> Finding:
    """Decode a compact row with the same validation and errors as a page record."""
    try:
        decoder = _CompactDecoder(row)
        finding = decoder.value()
        if (
            type(finding) is not Finding or decoder.offset != len(row.data)
            or decoder.substituted != len(row.substitutions)
        ):
            raise AnalysisFindingIntegrityError("analysis finding record is invalid")
        if row.flag == 1:
            from bundleInspector.reporter.redaction import _mark_finding_redaction_proof

            _mark_finding_redaction_proof(finding)
        return finding
    except (ValueError, TypeError, OverflowError, UnicodeError, struct.error) as exc:
        raise AnalysisFindingIntegrityError("analysis finding record cannot be decoded") from exc


def _plain_shared_value(value: object) -> bool:
    """Whether a decoded value holds only plain containers and immutable leaves (no model)."""
    pending: list[object] = [value]
    while pending:
        item = pending.pop()
        if isinstance(item, dict):
            if type(item) is not dict:
                return False
            pending.extend(item.values())
        elif isinstance(item, (list, tuple)):
            if type(item) is not list and type(item) is not tuple:
                return False
            pending.extend(item)
        elif type(item) not in _SHARED_LEAF_TYPES and not isinstance(item, Enum):
            return False
    return True


@dataclass
class AnalysisFindingDegradation:
    """Findings a journal stored by R2-01b's rule, or did not store because of a quota.

    R2-01b's rule applied at the journal layer: a finding whose encoded record is over
    ``MAX_RECORD_BYTES`` is stored without the file-level metadata of its file
    (`core.asset_analyzer._FILE_METADATA_KEYS`). When another finding of that file in the same
    finding set carries the metadata, nothing is lost (the correlator unions those keys over a
    file's findings; the record names that carrier in ``metadata["file_metadata_ref"]`` when it was
    stored before it): ``elided_findings``. When no finding of the file in the set carries it, that
    metadata is lost: ``metadata_dropped_findings``. A finding still over the limit without it is not
    stored: ``dropped_findings`` (by category).

    A finding that would take its finding set over a journal quota is not stored, nor is any later
    finding of that set: ``quota_dropped`` counts them by quota (`QUOTA_BYTES`, `QUOTA_ENTRIES`,
    `QUOTA_BLOCKS`; see `AnalysisFindingJournal.append`).
    """

    elided_findings: int = 0
    metadata_dropped_findings: int = 0
    dropped_findings: dict[str, int] = field(default_factory=dict)
    quota_dropped: dict[str, int] = field(default_factory=dict)

    def empty(self) -> bool:
        return not (
            self.elided_findings or self.metadata_dropped_findings or self.dropped_findings
            or self.quota_dropped
        )

    def add(self, other: AnalysisFindingDegradation) -> None:
        self.elided_findings += other.elided_findings
        self.metadata_dropped_findings += other.metadata_dropped_findings
        for category, count in other.dropped_findings.items():
            self.dropped_findings[category] = self.dropped_findings.get(category, 0) + count
        for reason, count in other.quota_dropped.items():
            self.quota_dropped[reason] = self.quota_dropped.get(reason, 0) + count


class AnalysisFindingDegradationLedger:
    """What the journals of one store degraded and the run has not disclosed yet (drained)."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._pending = AnalysisFindingDegradation()

    def record(self, degradation: AnalysisFindingDegradation) -> None:
        if degradation.empty():
            return
        with self._lock:
            self._pending.add(degradation)

    def drain(self) -> AnalysisFindingDegradation | None:
        """Return and clear what was recorded since the last drain (``None`` when nothing)."""
        with self._lock:
            pending, self._pending = self._pending, AnalysisFindingDegradation()
        return None if pending.empty() else pending


class AnalysisFindingAdmission:
    """The room a run's analysis findings may take in its store's journal directory.

    Every stage after analysis writes a full copy of the analysis findings into the same directory
    (`later_copies`: correlation, classification and finalization on every journal path). While
    it is open, an analysis finding is admitted only if the journal keeps room for those copies of
    every analysis finding admitted so far: retained + page + later_copies * (analysis + page) <=
    MAX_JOURNAL_BYTES, the same for directory entries (a copy needs at least one page per
    MAX_BLOCK_BYTES or ANALYSIS_FINDING_BLOCK_MAX_RECORDS records), and the analysis findings'
    pages, which form one finding set, stay within ANALYSIS_FINDING_JOURNAL_MAX_BLOCKS. A set that
    must hold exact copies (strict) gets the same room check without being counted as analysis.
    Each derived copy (`JournalFindings(..., derived=True)`) takes one reserved copy when it
    starts. Once an analysis finding is refused, every later one is refused too.

    A run whose findings and copies fit under the quotas satisfies these checks at every
    admission (each of those copies is at least as large as the analysis findings), so it is
    admitted exactly as without this reservation. One admission serves all journals of a store;
    appends to one directory are serialized by its writer lock.
    """

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.active = False
        self.later_copies = 0
        self.bytes = 0
        self.blocks = 0
        self.records = 0
        self.refused: str | None = None

    def open(self, later_copies: int, base: JournalFindings | None = None) -> None:
        """Start a run's analysis: ``base`` holds the analysis findings it resumes from."""
        if type(later_copies) is not int or later_copies < 0:
            raise ValueError("analysis admission later_copies must be a non-negative integer")
        with self._lock:
            self.active = True
            self.later_copies = later_copies
            self.bytes = base.size_bytes if base is not None else 0
            self.blocks = len(base.blocks) if base is not None else 0
            self.records = len(base) if base is not None else 0
            self.refused = None

    def room(self, retained: int, page_bytes: int, records: int, entries: int, *, charge: bool) -> str | None:
        """The quota publishing a page would leave too small for the later copies (``None``: it fits).

        ``charge``: the page holds analysis findings (they are copied later), else it is a strict set.
        """
        with self._lock:
            copies = self.later_copies
            analysis_bytes = self.bytes + (page_bytes if charge else 0)
            analysis_records = self.records + (records if charge else 0)
            if retained + page_bytes + copies * analysis_bytes > MAX_JOURNAL_BYTES:
                return QUOTA_BYTES
            copy_pages = max(
                -(-analysis_bytes // MAX_BLOCK_BYTES),
                -(-analysis_records // ANALYSIS_FINDING_BLOCK_MAX_RECORDS),
            )
            if entries + 2 + copies * copy_pages > MAX_DIRECTORY_ENTRIES:
                return QUOTA_ENTRIES
            if charge and self.blocks + 1 > ANALYSIS_FINDING_JOURNAL_MAX_BLOCKS:
                return QUOTA_BLOCKS
            return None

    def admitted(self, size_bytes: int, records: int) -> None:
        with self._lock:
            self.bytes += size_bytes
            self.blocks += 1
            self.records += records

    def refuse(self, reason: str) -> None:
        with self._lock:
            if self.refused is None:
                self.refused = reason

    def copy_started(self) -> None:
        with self._lock:
            self.later_copies = max(0, self.later_copies - 1)


def _file_metadata_keys() -> tuple[str, ...]:
    from bundleInspector.core.asset_analyzer import _FILE_METADATA_KEYS

    return _FILE_METADATA_KEYS


class _PageValue(_SharedValue):
    """A file-level metadata value of the page being written; ``index`` once a frame holds it.

    ``source`` is the object it was encoded from: findings of one analysis, and findings read
    from one page, share it. It is kept alive so that its identity stays its own.
    """

    __slots__ = ("source", "index")

    def __init__(self, source: object, encoded: bytes, owner: _DecodedSharedValues) -> None:
        super().__init__(encoded, owner)
        self.source = source
        self.index: int | None = None


class _PageValues:
    """The file-level metadata values of the page being written, each encoded and stored once."""

    def __init__(self) -> None:
        self._decoded = _DecodedSharedValues()
        self._by_identity: dict[int, _PageValue | None] = {}
        self._by_encoding: dict[bytes, _PageValue] = {}
        self._alive: list[object] = []
        # The values the page holds, by index.
        self.stored: list[_SharedValue] = []

    def find(self, value: object) -> _PageValue | None:
        """The page value of a metadata value; ``None`` for one a reference would not shorten."""
        if id(value) in self._by_identity:
            return self._by_identity[id(value)]
        encoder = _Encoder(MAX_RECORD_BYTES - 1)
        encoder.value(value, 2)
        encoded = bytes(encoder.data)
        found = self._by_encoding.get(encoded)
        if found is None and len(encoded) >= _READER_SHARED_MIN_BYTES:
            found = self._by_encoding[encoded] = _PageValue(value, encoded, self._decoded)
        self._by_identity[id(value)] = found
        self._alive.append(value)
        return found

    def missing(self, used: Iterable[_PageValue]) -> list[_PageValue]:
        """The values of ``used`` the page does not hold yet, in their first order."""
        return [entry for entry in dict.fromkeys(used) if entry.index is None]

    def adopt(self, used: Iterable[_PageValue]) -> None:
        """Take over the values of a record that did not fit the previous page."""
        for entry in dict.fromkeys(used):
            entry.index = None
            entry._owner = self._decoded
            self._by_identity[id(entry.source)] = entry
            self._by_encoding[entry.encoded] = entry

    def store(self, entry: _PageValue) -> None:
        entry.index = len(self.stored)
        self.stored.append(entry)

    def decode(self, plaintext: bytes) -> object:
        """Decode a record written for this page (its values may still wait for their frames)."""
        self._decoded.start_row()
        decoder = _RecordDecoder(plaintext, self.stored)
        snapshot = decoder.value()
        if decoder.offset != len(plaintext):
            raise AnalysisFindingIntegrityError("analysis finding snapshot is invalid")
        return snapshot


class _RecordEncoder(_Encoder):
    """The codec encoder of one record; a page value is written as a reference."""

    hook_depth = 2

    def __init__(self, limit: int, values: Mapping[int, _PageValue]) -> None:
        super().__init__(limit)
        self.values = values
        self.used: list[_PageValue] = []
        # (offset of the index, value) of each reference: the index is known when it is stored.
        self.references: list[tuple[int, _PageValue]] = []

    def value(self, value: object, depth: int = 0) -> None:
        entry = self.values.get(id(value)) if depth == 2 else None
        if entry is None:
            super().value(value, depth)
            return
        self.write(_VALUE_REFERENCE)
        self.references.append((len(self.data), entry))
        self.write(_U32.pack(0))


class _Record:
    """One encoded finding and the page values it refers to."""

    __slots__ = ("data", "references")

    def __init__(self, encoder: _RecordEncoder) -> None:
        self.data = encoder.data
        self.references = encoder.references

    @property
    def values(self) -> list[_PageValue]:
        return [entry for _offset, entry in self.references]

    def frame_bytes(self, missing: Sequence[_PageValue]) -> int:
        """The page bytes of the record's frame and of the frames of its ``missing`` values."""
        return 1 + len(self.data) + _FRAME_OVERHEAD + sum(
            1 + len(entry.encoded) + _FRAME_OVERHEAD for entry in missing
        )

    def plaintext(self) -> bytes:
        """The encoding, once the page holds every value it refers to."""
        for offset, entry in self.references:
            assert entry.index is not None
            _U32.pack_into(self.data, offset, entry.index)
        return bytes(self.data)


def _encode_finding(finding: Finding, page: _PageValues) -> _Record:
    """Encode a finding for ``page``; the record limit counts the values it refers to."""
    metadata = finding.metadata
    values: dict[int, _PageValue] = {}
    if type(metadata) is dict:
        for key in _file_metadata_keys():
            value = metadata.get(key)
            if type(value) is dict or type(value) is list:
                entry = page.find(value)
                if entry is not None:
                    values[id(value)] = entry
    limit = MAX_RECORD_BYTES - 1
    encoder = _RecordEncoder(limit, values)
    encoder.value(finding)
    size = len(encoder.data) + sum(
        len(entry.encoded) - 1 - _U32.size for _offset, entry in encoder.references
    )
    if size > limit:
        raise SpoolLimitError(size_bytes=size, max_bytes=limit, scope="record")
    return _Record(encoder)


def _file_key(finding: Finding) -> bytes:
    """A compact, injective identity of a finding's file (URL and content hash) for carrier maps."""
    digest = hashlib.blake2b(digest_size=16)
    for part in (finding.evidence.file_url, finding.evidence.file_hash):
        encoded = part.encode("utf-8", "surrogatepass")
        digest.update(_U64.pack(len(encoded)))
        digest.update(encoded)
    return digest.digest()


class AnalysisFindingJournal:
    """One owned directory of immutable pages using a supplied checkpoint key.

    Opening with ``existing_only`` never creates directories or lock files.
    Explicit append is still permitted, including after a restart. Reads use
    no writer locks and authenticate the entire current page before decoding.
    Old and orphan pages remain charged to the writer's 32 GiB disk quota.
    """

    def __init__(
        self, directory: Path, *, job_id: str, cipher: AESGCM, existing_only: bool = False,
        degradation_ledger: AnalysisFindingDegradationLedger | None = None,
        admission: AnalysisFindingAdmission | None = None,
    ) -> None:
        """``degradation_ledger`` receives what `append` stores by R2-01b's rule or leaves out at a
        quota; a store shares one ledger and one ``admission`` (`AnalysisFindingAdmission`) across
        its journals so that the run discloses it (`FindingStore`)."""
        if type(cipher) is not AESGCM:
            raise TypeError("analysis finding journal requires an existing AESGCM cipher")
        if type(job_id) is not str or not 1 <= len(job_id) <= 256:
            raise ValueError("analysis finding journal job identity is invalid")
        if type(existing_only) is not bool:
            raise TypeError("analysis finding journal existing_only must be boolean")
        encoded_job = job_id.encode("utf-8")
        requested = Path(directory).absolute()
        for parent in requested.parents:
            _directory_identity(parent)
        if existing_only:
            _directory_identity(requested)
            self.directory = requested.resolve(strict=True)
        else:
            self.directory = ensure_safe_directory(requested)
        self._pins = tuple(
            (path, _directory_identity(path))
            for path in (self.directory, *self.directory.parents)
        )
        self._cipher = cipher
        self._aad_prefix = _AAD_DOMAIN + _CODEC_FINGERPRINT + _U32.pack(len(encoded_job)) + encoded_job
        self._lock_target = self.directory / "journal-writer"
        self._lock_name = _lock_path(self._lock_target).name
        self._generation_path = self.directory / "journal-generation"
        self._known_generation: bytes | None = None
        self._known_stamp: tuple[int, int] | None = None
        self._known_retained: int | None = None
        self._known_entries = 0
        self._write_lock = threading.RLock()
        self.degradation_ledger = degradation_ledger or AnalysisFindingDegradationLedger()
        self.admission = admission

    def _directories(self) -> None:
        if any(_directory_identity(path) != identity for path, identity in self._pins):
            raise AnalysisFindingIntegrityError("analysis finding journal directory changed")

    def _aad(self, generation: str, ordinal: int) -> bytes:
        return self._aad_prefix + bytes.fromhex(generation) + _U64.pack(ordinal)

    def _directory_stamp(self) -> tuple[int, int]:
        metadata = self.directory.stat()
        return metadata.st_mtime_ns, metadata.st_ctime_ns

    def _writer_generation(self) -> bytes | None:
        try:
            value = _read_existing_regular_bytes_bounded(self._generation_path, max_bytes=32)
        except FileNotFoundError:
            return None
        if len(value) != 32 or re.fullmatch(b"[0-9a-f]{32}", value) is None:
            raise AnalysisFindingIntegrityError("analysis finding writer generation is invalid")
        return value

    def _retained_bytes(self) -> int:
        self._directories()
        generation = self._writer_generation()
        stamp = self._directory_stamp()
        if (
            self._known_retained is not None and generation == self._known_generation
            and stamp == self._known_stamp
        ):
            return self._known_retained
        total = entries = 0
        with os.scandir(self.directory) as children:
            for entry in children:
                entries += 1
                if entries > MAX_DIRECTORY_ENTRIES:
                    raise AnalysisFindingLimitError(_QUOTA_MESSAGES[QUOTA_ENTRIES], reason=QUOTA_ENTRIES)
                metadata = safe_regular_file_stat(self.directory / entry.name)
                if entry.name in {self._lock_name, self._generation_path.name}:
                    continue
                if not (
                    _BLOCK_NAME.fullmatch(entry.name) or _TEMP_NAME.fullmatch(entry.name)
                    or _GENERATION_TEMP.fullmatch(entry.name)
                ):
                    raise AnalysisFindingIntegrityError("analysis finding journal entry is unexpected")
                total += metadata.st_size
                if total > MAX_JOURNAL_BYTES:
                    raise AnalysisFindingLimitError(_QUOTA_MESSAGES[QUOTA_BYTES], reason=QUOTA_BYTES)
        self._directories()
        self._known_generation = generation
        self._known_stamp = self._directory_stamp()
        self._known_retained = total
        self._known_entries = entries
        return total

    @staticmethod
    def _record_plaintext(
        finding: Finding, carriers: dict[bytes, str], found: dict[bytes, str],
        elided: dict[bytes, int], dropped: dict[str, int], record_limit_rule: bool,
        page: _PageValues,
    ) -> tuple[_Record | None, bytes | None]:
        """The record of one finding; over the record limit, R2-01b's rule (see
        `AnalysisFindingDegradation`); ``None`` when the finding cannot be stored at all. The second
        value is the file key the record was counted under in ``elided`` (``None`` otherwise).

        ``carriers`` are the set's earlier carriers by file, ``found`` this append's. Only the record
        size limit is degraded; every other encoding failure keeps propagating.
        """
        metadata = finding.metadata
        keys = _file_metadata_keys()
        try:
            record = _encode_finding(finding, page)
        except SpoolLimitError as error:
            if error.scope != "record" or not record_limit_rule:
                raise
        else:
            if type(metadata) is dict and any(key in metadata for key in keys):
                found.setdefault(_file_key(finding), finding.id)
            return record, None
        from bundleInspector.core.report_budget import FILE_METADATA_REF_KEY

        if type(metadata) is dict and any(key in metadata for key in keys):
            file_key = _file_key(finding)
            reduced = {key: value for key, value in metadata.items() if key not in keys}
            carrier = found.get(file_key) or carriers.get(file_key)
            if carrier is not None:
                reduced[FILE_METADATA_REF_KEY] = carrier
            # A captured redaction proof is verified against this stored record (`append`); the
            # removed keys are never part of its redaction profile.
            candidate = finding.model_copy(update={"metadata": reduced})
            try:
                record = _encode_finding(candidate, page)
            except SpoolLimitError as error:
                if error.scope != "record":
                    raise
            else:
                elided[file_key] = elided.get(file_key, 0) + 1
                return record, file_key
        category = finding.category.value if isinstance(finding.category, Enum) else str(finding.category)
        dropped[category] = dropped.get(category, 0) + 1
        return None, None

    def append(
        self, findings: Iterable[Finding], *,
        file_metadata_carriers: dict[bytes, str] | None = None, record_limit_rule: bool = True,
        finding_set: JournalFindings | None = None,
    ) -> list[AnalysisFindingBlock]:
        """Publish bounded pages; only successful complete appends return descriptors.

        A failed append may leave immutable orphan pages. They are never reused
        or silently deleted, and remain included in the retained-byte quota.

        A finding whose record exceeds the record limit is stored by R2-01b's rule (or, if even that
        cannot fit, not stored) and `degradation_ledger` records it; with ``record_limit_rule``
        false it raises `SpoolLimitError` instead. ``file_metadata_carriers`` is the finding set's
        map of the first finding carrying each file's metadata (`JournalFindings`): it is read, and
        updated after a successful append.

        A finding whose page would take the directory, the append, ``finding_set`` or the run's
        analysis findings (`admission`, see `AnalysisFindingAdmission`) over a quota is not stored,
        nor is any later finding of the append: the pages before it are published, the ledger
        counts every left-out finding by quota (`AnalysisFindingDegradation.quota_dropped`) and
        ``finding_set`` admits nothing more. With ``record_limit_rule`` false (a set that must hold
        exact copies) the append raises `AnalysisFindingLimitError` instead.
        """
        strict = not record_limit_rule
        carriers: dict[bytes, str] = {} if file_metadata_carriers is None else file_metadata_carriers
        found: dict[bytes, str] = {}
        elided: dict[bytes, int] = {}
        dropped: dict[str, int] = {}
        quota_dropped: dict[str, int] = {}
        derived = finding_set is not None and finding_set._derived
        refused = finding_set._refused if finding_set is not None else None
        with self._write_lock:
            self._directories()
            with atomic_file_transaction(self._lock_target) as transaction:
                retained = 0
                try:
                    retained = self._retained_bytes()
                except AnalysisFindingLimitError as error:
                    if strict or error.reason is None:
                        raise
                    refused = refused or error.reason
                    if finding_set is not None:
                        finding_set._refused = refused
                admission = self.admission if self.admission is not None and self.admission.active else None
                if derived and finding_set is not None and not finding_set._copy_started:
                    finding_set._copy_started = True
                    if admission is not None:
                        admission.copy_started()
                charge = admission is not None and not strict and not derived
                if charge and admission is not None and admission.refused is not None:
                    refused = refused or admission.refused
                    if finding_set is not None:
                        finding_set._refused = refused
                set_blocks = len(finding_set._blocks) if finding_set is not None else 0
                set_bytes = finding_set._size_bytes if finding_set is not None else 0
                result: list[AnalysisFindingBlock] = []
                published = 0
                generation = secrets.token_hex(16)
                page = bytearray(_PAGE_PREFIX + _U32.pack(0))
                page_values = _PageValues()
                count = frames = 0

                def room(page_bytes: int, records: int) -> str | None:
                    """The quota publishing a page of ``page_bytes`` would exceed (``None``: none)."""
                    if (
                        retained + page_bytes > MAX_JOURNAL_BYTES
                        or set_bytes + published + page_bytes > MAX_JOURNAL_BYTES
                    ):
                        return QUOTA_BYTES
                    if self._known_entries + 2 > MAX_DIRECTORY_ENTRIES:
                        return QUOTA_ENTRIES
                    if set_blocks + len(result) >= ANALYSIS_FINDING_JOURNAL_MAX_BLOCKS:
                        return QUOTA_BLOCKS
                    if admission is not None and not derived:
                        return admission.room(retained, page_bytes, records, self._known_entries, charge=charge)
                    return None

                def publish() -> None:
                    nonlocal retained, published, page, page_values, count, frames, generation
                    if count == 0:
                        return
                    _U32.pack_into(page, len(_PAGE_PREFIX), count)
                    payload = bytes(page)
                    path = self.directory / (generation + ".block")
                    if not _BLOCK_NAME.fullmatch(path.name):
                        raise AnalysisFindingIntegrityError("analysis finding generation is invalid")
                    # A fresh token is immutable even if a supplied random source
                    # repeats. Never replace an earlier page with different data.
                    try:
                        safe_regular_file_stat(path)
                    except FileNotFoundError:
                        pass
                    else:
                        raise AnalysisFindingIntegrityError("analysis finding generation already exists")
                    self._directories()
                    # A failed or uncertain write invalidates cached accounting;
                    # the next writer rescans and charges every orphan/temp.
                    self._known_retained = None
                    transaction.write_bytes(path, payload)
                    marker = secrets.token_hex(16).encode("ascii")
                    transaction.write_bytes(self._generation_path, marker)
                    self._directories()
                    result.append(AnalysisFindingBlock(
                        generation=generation, count=count, size_bytes=len(payload),
                        sha256=hashlib.sha256(payload).hexdigest(),
                    ))
                    retained += len(payload)
                    published += len(payload)
                    if charge and admission is not None:
                        admission.admitted(len(payload), count)
                    self._known_entries += 1 + int(self._known_generation is None)
                    self._known_generation = marker
                    self._known_stamp = self._directory_stamp()
                    self._known_retained = retained
                    page = bytearray(_PAGE_PREFIX + _U32.pack(0))
                    page_values = _PageValues()
                    count = frames = 0
                    generation = secrets.token_hex(16)

                def write_frame(plaintext: bytes) -> None:
                    nonlocal frames
                    nonce = os.urandom(12)
                    ciphertext = self._cipher.encrypt(nonce, plaintext, self._aad(generation, frames))
                    page.extend(_U32.pack(len(ciphertext)))
                    page.extend(nonce)
                    page.extend(ciphertext)
                    frames += 1

                for finding in findings:
                    if type(finding) is not Finding:
                        raise SpoolUnsupported("analysis finding journal requires native findings")
                    values = object.__getattribute__(finding, "__dict__")
                    fields = set(Finding.__pydantic_fields__)
                    if type(values) is not dict or set(values) - {_PROOF_FIELD} != fields:
                        raise SpoolUnsupported("analysis finding journal rejects extension state")
                    if refused is not None:
                        quota_dropped[refused] = quota_dropped.get(refused, 0) + 1
                        continue
                    captured_proof = dict.get(values, _PROOF_FIELD)
                    record, elided_key = self._record_plaintext(
                        finding, carriers, found, elided, dropped, record_limit_rule, page_values,
                    )
                    if record is None:
                        continue
                    missing = page_values.missing(record.values)
                    required = record.frame_bytes(missing)
                    if count and (
                        len(page) + required > MAX_BLOCK_BYTES
                        or count >= ANALYSIS_FINDING_BLOCK_MAX_RECORDS
                    ):
                        publish()
                        page_values.adopt(record.values)
                        missing = page_values.missing(record.values)
                        required = record.frame_bytes(missing)
                    if len(page) + required > MAX_BLOCK_BYTES:
                        raise AnalysisFindingLimitError("analysis finding record exceeds page limit")
                    # The values' indexes are known now; their frames are written with the record.
                    stored = len(page_values.stored)
                    for entry in missing:
                        page_values.store(entry)
                    plaintext = record.plaintext()
                    verified = False
                    if type(captured_proof) is bytes:
                        from bundleInspector.reporter.redaction import _has_finding_redaction_proof

                        # Bind trust to the encoded fields, not a mutable original
                        # checked before or after serialization. Only this bounded
                        # temporary receives the captured, still-untrusted bytes.
                        snapshot = page_values.decode(plaintext)
                        if type(snapshot) is not Finding:
                            raise AnalysisFindingIntegrityError("analysis finding snapshot is invalid")
                        dict.__setitem__(
                            object.__getattribute__(snapshot, "__dict__"), _PROOF_FIELD, captured_proof,
                        )
                        verified = _has_finding_redaction_proof(snapshot)
                        del snapshot
                    reason = room(len(page) + required, count + 1)
                    if reason is not None:
                        if strict:
                            raise AnalysisFindingLimitError(_QUOTA_MESSAGES[reason], reason=reason)
                        # Not stored: never a carrier of its file's metadata, nor an elided record.
                        file_key = _file_key(finding)
                        if found.get(file_key) == finding.id:
                            del found[file_key]
                        if elided_key is not None:
                            elided[elided_key] -= 1
                            if not elided[elided_key]:
                                del elided[elided_key]
                        publish()
                        refused = reason
                        if finding_set is not None:
                            finding_set._refused = reason
                        if charge and admission is not None:
                            admission.refuse(reason)
                        quota_dropped[reason] = quota_dropped.get(reason, 0) + 1
                        continue
                    for value in page_values.stored[stored:]:
                        write_frame(bytes((_PAGE_VALUE_FLAG,)) + value.encoded)
                    write_frame(bytes((verified,)) + plaintext)
                    del plaintext, record
                    count += 1
                    if finding_set is not None:
                        finding_set._accepted += 1
                publish()
        degradation = AnalysisFindingDegradation(dropped_findings=dropped, quota_dropped=quota_dropped)
        for file_key, findings_count in elided.items():
            # Classified once the whole append is known: a later finding of the file may carry it.
            if file_key in found or file_key in carriers:
                degradation.elided_findings += findings_count
            else:
                degradation.metadata_dropped_findings += findings_count
        for file_key, finding_id in found.items():
            carriers.setdefault(file_key, finding_id)
        self.degradation_ledger.record(degradation)
        return result

    def has_room(self, size_bytes: int, records: int) -> bool:
        """Whether a finding set of ``size_bytes`` in ``records`` records fits the directory's byte,
        entry and page quotas now (each page holds at most MAX_BLOCK_BYTES and
        ANALYSIS_FINDING_BLOCK_MAX_RECORDS records)."""
        with self._write_lock:
            try:
                retained = self._retained_bytes()
            except AnalysisFindingLimitError as error:
                if error.reason is None:
                    raise
                return False
            pages = max(
                1, -(-size_bytes // MAX_BLOCK_BYTES), -(-records // ANALYSIS_FINDING_BLOCK_MAX_RECORDS),
            )
            return (
                retained + size_bytes <= MAX_JOURNAL_BYTES
                and self._known_entries + 1 + pages <= MAX_DIRECTORY_ENTRIES
                and pages <= ANALYSIS_FINDING_JOURNAL_MAX_BLOCKS
            )

    def count(self, blocks: Iterable[AnalysisFindingBlock]) -> int:
        return sum(block.count for block in _descriptors(blocks))

    def _authenticated_records(self, block: AnalysisFindingBlock) -> tuple[list[bytes], list[bytes]]:
        """The plaintext finding records of a page, and the encodings of the values they refer to."""
        self._directories()
        payload = _read_existing_regular_bytes_bounded(
            self.directory / (block.generation + ".block"), max_bytes=MAX_BLOCK_BYTES,
        )
        self._directories()
        if len(payload) != block.size_bytes or not hmac.compare_digest(
            hashlib.sha256(payload).hexdigest(), block.sha256,
        ):
            raise AnalysisFindingIntegrityError("analysis finding page digest does not match")
        if (
            payload[:len(_PAGE_PREFIX)] != _PAGE_PREFIX or len(payload) < _HEADER_BYTES
            or _U32.unpack_from(payload, len(_PAGE_PREFIX))[0] != block.count
        ):
            raise AnalysisFindingIntegrityError("analysis finding page header is invalid")
        offset = _HEADER_BYTES
        records: list[bytes] = []
        values: list[bytes] = []
        ordinal = 0
        try:
            while len(records) < block.count:
                if offset + _U32.size + 12 > len(payload):
                    raise AnalysisFindingIntegrityError("analysis finding frame is truncated")
                length = _U32.unpack_from(payload, offset)[0]
                offset += _U32.size
                nonce = payload[offset:offset + 12]
                offset += 12
                if not 17 <= length <= MAX_RECORD_BYTES + 16 or offset + length > len(payload):
                    raise AnalysisFindingIntegrityError("analysis finding frame length is invalid")
                plaintext = self._cipher.decrypt(
                    nonce, payload[offset:offset + length], self._aad(block.generation, ordinal),
                )
                if plaintext[0] == _PAGE_VALUE_FLAG:
                    values.append(plaintext[1:])
                else:
                    records.append(plaintext)
                ordinal += 1
                offset += length
        except InvalidTag as exc:
            raise AnalysisFindingIntegrityError("analysis finding page authentication failed") from exc
        if offset != len(payload):
            raise AnalysisFindingIntegrityError("analysis finding page has trailing records")
        return records, values

    def iter_findings(self, blocks: Iterable[AnalysisFindingBlock]) -> Iterator[Finding]:
        for block in _descriptors(blocks):
            records, encodings = self._authenticated_records(block)
            decoded = _DecodedSharedValues()
            values = [_SharedValue(encoded, decoded) for encoded in encodings]
            del encodings
            for plaintext in records:
                decoded.start_row()
                yield _decode_record(plaintext, _RecordDecoder, values)[0]
            del records, values, decoded

    def validate(self, blocks: Iterable[AnalysisFindingBlock]) -> None:
        """Check every referenced page and record without retaining decoded models."""
        for finding in self.iter_findings(blocks):
            del finding


class JournalFindings(Sequence[Finding]):
    """Replayable raw findings retaining only immutable ordered descriptors."""

    def __init__(
        self, journal: AnalysisFindingJournal, blocks: Iterable[AnalysisFindingBlock] = (),
        *, record_limit_rule: bool = True, derived: bool = False,
    ) -> None:
        """``record_limit_rule`` false: a finding over the record limit, or one a quota leaves no room
        for, raises instead of being stored by R2-01b's rule or left out
        (`AnalysisFindingJournal.append`), for sets that must hold exact copies. ``derived``: the
        full copy a stage after analysis makes of the analysis findings; it takes one of the copies
        the journal's `AnalysisFindingAdmission` keeps room for."""
        if type(journal) is not AnalysisFindingJournal:
            raise TypeError("journal findings requires a native analysis finding journal")
        self.journal = journal
        self._blocks = list(_descriptors(blocks))
        self._count = sum(block.count for block in self._blocks)
        self._size_bytes = sum(block.size_bytes for block in self._blocks)
        self._lock = threading.RLock()
        # The first finding carrying each file's metadata among those this set appended
        # (`AnalysisFindingJournal.append`); a set made from existing blocks starts without any.
        self._file_metadata_carriers: dict[bytes, str] = {}
        self._record_limit_rule = record_limit_rule
        self._derived = derived
        # The quota that stopped this set's admission (sticky), and whether a derived set has
        # taken its reserved copy.
        self._refused: str | None = None
        self._copy_started = False
        self._accepted = self._count

    @property
    def blocks(self) -> tuple[AnalysisFindingBlock, ...]:
        with self._lock:
            return tuple(self._blocks)

    @property
    def size_bytes(self) -> int:
        """The bytes of this set's pages."""
        return self._size_bytes

    @property
    def accepted(self) -> int:
        """Findings this set has stored, counting those of an `extend` still running.

        A producer feeding `extend` compares it before yielding a finding and when it resumes: the
        finding was stored only if it grew (R2-01b's record limit or a quota may leave it out).
        """
        return self._accepted

    def __len__(self) -> int:
        return self._count

    def __iter__(self) -> Iterator[Finding]:
        return self.journal.iter_findings(self.blocks)

    @overload
    def __getitem__(self, index: int) -> Finding: ...

    @overload
    def __getitem__(self, index: slice) -> list[Finding]: ...

    def __getitem__(self, index: int | slice) -> Finding | list[Finding]:
        if isinstance(index, slice):
            selected = range(*index.indices(len(self)))
            if not selected:
                return []
            result = []
            lower, upper = min(selected[0], selected[-1]), max(selected[0], selected[-1])
            offset = 0
            for block in self._blocks:
                end = offset + block.count
                if end > lower and offset <= upper:
                    for ordinal, finding in enumerate(self.journal.iter_findings((block,)), offset):
                        if ordinal in selected:
                            result.append(finding)
                offset = end
                if offset > upper:
                    break
            if selected.step < 0:
                result.reverse()
            return result
        if not isinstance(index, int):
            raise TypeError("finding index must be an integer or slice")
        if index < 0:
            index += len(self)
        if not 0 <= index < len(self):
            raise IndexError("finding index out of range")
        offset = 0
        for block in self._blocks:
            if index < offset + block.count:
                for ordinal, finding in enumerate(self.journal.iter_findings((block,)), offset):
                    if ordinal == index:
                        return finding
            offset += block.count
        raise IndexError("finding index out of range")

    def extend(self, findings: Iterable[Finding]) -> None:
        """Append to the journal and this set (see `AnalysisFindingJournal.append` for the rules;
        it keeps this set within its byte and page quotas)."""
        with self._lock:
            added = self.journal.append(
                findings, file_metadata_carriers=self._file_metadata_carriers,
                record_limit_rule=self._record_limit_rule, finding_set=self,
            )
            size_bytes = sum(block.size_bytes for block in added)
            self._blocks.extend(added)
            self._count += sum(block.count for block in added)
            self._size_bytes += size_bytes

    def append(self, finding: Finding) -> None:
        self.extend((finding,))


class AnalysisFindingReader:
    """Bounded random access to an immutable descriptor snapshot.

    Returned native models are shared cache entries and must be treated as
    read-only. The reader retains at most one authenticated plaintext page and
    a decoded LRU bounded by both record count and bytes: a row decoded from its
    page counts its original plaintext bytes, a rebuilt row (below) its compact
    bytes plus the measured size of the shared values it holds that the decoded
    cache may drop.

    A second level serves repeated random access (sorting and graph passes),
    where every pass over more rows than the LRU holds would otherwise decode
    each row in full again, usually after re-authenticating its whole page. It
    starts with the first out-of-order decode, so a strictly ascending consumer
    never uses it. From then on each record decoded from its authenticated page
    is also kept as a compact copy: metadata values of at least
    ``_READER_SHARED_MIN_BYTES`` encoded bytes that hold only plain containers
    and immutable leaves are cut out and stored once per exact encoding (the
    file-level tables a finding repeats from its asset). A row missing from the
    LRU is then rebuilt from its compact copy without touching the page. Rows
    decoded from a page are never shared with anything; a rebuilt row is decoded
    afresh except for those exact shared values, whose decoded forms rows rebuilt
    by this reader may have in common. Compact copies and shared encodings have
    separate fixed byte budgets; a record that does not fit keeps the page path.
    The decoded shared values the reader keeps are bounded by their measured
    Python size (`_DecodedSharedValues`); a value it does not keep is decoded again
    when a later rebuild needs it. Closing releases all reader-owned page, model,
    compact, decoded and journal references.
    """

    def __init__(self, source: JournalFindings) -> None:
        if type(source) is not JournalFindings:
            raise TypeError("analysis finding reader requires native journal findings")
        if type(source.journal) is not AnalysisFindingJournal:
            raise TypeError("analysis finding reader requires a native analysis finding journal")
        self._journal: AnalysisFindingJournal | None = source.journal
        self._blocks = source.blocks
        ends = []
        count = 0
        for block in self._blocks:
            count += block.count
            ends.append(count)
        self._ends = tuple(ends)
        self._count = count
        self._page_index: int | None = None
        self._records: list[bytes] | None = None
        self._values: tuple[_SharedValue, ...] = ()
        self._values_kept = True
        self._cache: OrderedDict[int, tuple[Finding, int]] = OrderedDict()
        self._cache_bytes = 0
        self._highest_decoded = -1
        self._compacting = False
        self._compact: dict[int, _CompactRow] = {}
        self._compact_bytes = 0
        self._shared: dict[bytes, _SharedValue] = {}
        self._shared_bytes = 0
        self._decoded = _DecodedSharedValues()

    def get(self, index: int) -> Finding:
        journal = self._journal
        if journal is None:
            raise ValueError("analysis finding reader is closed")
        if not isinstance(index, int):
            raise TypeError("finding index must be an integer")
        if index < 0:
            index += self._count
        if not 0 <= index < self._count:
            raise IndexError("finding index out of range")
        cached = self._cache.get(index)
        if cached is not None:
            self._cache.move_to_end(index)
            return cached[0]
        compact = self._compact.get(index)
        if compact is not None:
            self._decoded.start_row()
            finding = _rebuild_record(compact)
            # Shared values the decoded cache may drop stay alive through a cached row,
            # so they count toward the row's size.
            size_bytes = 1 + len(compact.data) + self._decoded.transient_bytes()
            if self._make_room(size_bytes):
                self._cache[index] = finding, size_bytes
                self._cache_bytes += size_bytes
            return finding
        page_index = bisect_right(self._ends, index)
        if page_index != self._page_index:
            # Drop the previous plaintext before authenticating another page.
            self._records = None
            self._values = ()
            self._page_index = None
            self._records, encodings = journal._authenticated_records(self._blocks[page_index])
            self._values, self._values_kept = self._page_values(encodings)
            del encodings
            self._page_index = page_index
        assert self._records is not None
        page_start = self._ends[page_index - 1] if page_index else 0
        plaintext = self._records[index - page_start]
        self._decoded.start_row()
        if not self._compacting and index <= self._highest_decoded:
            self._compacting = True
        self._highest_decoded = max(self._highest_decoded, index)
        if self._compacting:
            finding, decoder = _decode_record(plaintext, _SpanDecoder, self._values)
            assert isinstance(decoder, _SpanDecoder)
            self._keep_compact(index, plaintext[0], decoder, finding)
        else:
            finding = _decode_record(plaintext, _RecordDecoder, self._values)[0]
        size_bytes = len(plaintext) + self._decoded.transient_bytes()
        if self._make_room(size_bytes):
            self._cache[index] = finding, size_bytes
            self._cache_bytes += size_bytes
        return finding

    def _page_values(self, encodings: Iterable[bytes]) -> tuple[tuple[_SharedValue, ...], bool]:
        """A page's values, one entry per exact encoding while the shared budget allows it.

        The flag is False when a value is not among the kept ones: rows of such a page keep the
        page path, because a compact copy would hold that value beyond the budget.
        """
        values: list[_SharedValue] = []
        kept = True
        for encoded in encodings:
            shared = self._shared.get(encoded)
            if shared is None:
                shared = _SharedValue(encoded, self._decoded)
                if self._shared_bytes + len(encoded) <= _READER_SHARED_MAX_BYTES:
                    self._shared[encoded] = shared
                    self._shared_bytes += len(encoded)
                else:
                    kept = False
            values.append(shared)
        return tuple(values), kept

    def _make_room(self, size_bytes: int) -> bool:
        """Evict least recently used rows until a row of ``size_bytes`` fits the LRU."""
        if size_bytes > _READER_CACHE_MAX_BYTES:
            return False
        while self._cache and (
            len(self._cache) >= _READER_CACHE_MAX_RECORDS
            or self._cache_bytes + size_bytes > _READER_CACHE_MAX_BYTES
        ):
            _old_index, (_old_finding, old_size) = self._cache.popitem(last=False)
            self._cache_bytes -= old_size
            del _old_finding
        return True

    def _keep_compact(
        self, index: int, flag: int, decoder: _SpanDecoder, finding: Finding,
    ) -> None:
        """Keep a compact copy of one decoded record when both budgets allow it."""
        if not self._values_kept:
            return
        body = decoder.data
        metadata = finding.metadata
        planned: list[tuple[int, int, bytes]] = []
        new_shared_bytes = 0
        if type(metadata) is dict:
            for value in metadata.values():
                span = decoder.spans.get(id(value))
                if span is None:
                    continue
                start, end = span
                encoded = body[start:end]
                if encoded not in self._shared:
                    if (
                        self._shared_bytes + new_shared_bytes + len(encoded)
                        > _READER_SHARED_MAX_BYTES
                        or not _plain_shared_value(value)
                    ):
                        continue
                    new_shared_bytes += len(encoded)
                planned.append((start, end, encoded))
        size_bytes = len(body) - sum(end - start for start, end, _encoded in planned)
        if self._compact_bytes + size_bytes > _READER_COMPACT_MAX_BYTES:
            return
        pieces: list[bytes] = []
        substitutions: list[tuple[int, _SharedValue]] = []
        cursor = removed = 0
        for start, end, encoded in sorted(planned, key=lambda item: item[0]):
            shared = self._shared.get(encoded)
            if shared is None:
                shared = _SharedValue(encoded, self._decoded)
                self._shared[encoded] = shared
                self._shared_bytes += len(encoded)
            pieces.append(body[cursor:start])
            substitutions.append((start - removed, shared))
            removed += end - start
            cursor = end
        pieces.append(body[cursor:])
        self._compact[index] = _CompactRow(flag, b"".join(pieces), tuple(substitutions), self._values)
        self._compact_bytes += size_bytes

    def close(self) -> None:
        self._records = None
        self._values = ()
        self._page_index = None
        self._cache.clear()
        self._cache_bytes = 0
        self._compact.clear()
        self._compact_bytes = 0
        self._shared.clear()
        self._shared_bytes = 0
        self._decoded.clear()
        self._compacting = False
        self._highest_decoded = -1
        self._blocks = ()
        self._ends = ()
        self._count = 0
        self._journal = None

    def __enter__(self) -> AnalysisFindingReader:
        if self._journal is None:
            raise ValueError("analysis finding reader is closed")
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()
