"""Positions a report shows beside a finding, moved to the file as it was delivered.

The rules read the beautified text, so a position they record is a line of that text: a one-line
bundle seems to have a line 14. ``AssetAnalyzer`` maps ``Finding.evidence`` itself; the functions
here map the positions in a finding's metadata and in a file's link summary with the same
``LineMapper``. Another file's analysis reads the summary, which has no mapper of this file.

Not moved are the positions other code finds a syntax node or a recorded sink by: ``call_sites``,
``normalized_evidence``, ``request_trace`` and a taint flow's lines (``flow_locations`` names its
coordinate space).
"""

from __future__ import annotations

from collections.abc import Iterable, Iterator
from typing import TYPE_CHECKING, Any

from bundleInspector.normalizer.line_mapping import LineMapper

if TYPE_CHECKING:
    from bundleInspector.storage.models import Finding


def _entries(value: object, *keys: str) -> Iterator[dict[str, Any]]:
    """The objects of the list at ``keys`` below ``value``."""
    for key in keys:
        value = value.get(key) if isinstance(value, dict) else None
    if isinstance(value, list):
        yield from (item for item in value if isinstance(item, dict))


def _metadata_positions(metadata: dict[str, Any]) -> Iterator[object]:
    for path in (("url_resolution", "absolute"), ("request_reconstruction", "url", "absolute")):
        for item in _entries(metadata, *path):
            yield item.get("basis_location")
    for item in _entries(metadata, "request_reconstruction", "body", "variants"):
        yield item.get("caller")
    for item in _entries(metadata, "module_export_resolution", "references"):
        yield item.get("location")
    yield from _entries(metadata, "readers")


def _summary_positions(summary: dict[str, Any], member_paths: object) -> Iterator[object]:
    for module in _entries(summary, "modules"):
        yield from _entries(module, "exports")
    for path in _entries(member_paths, "paths"):
        yield from _entries(path, "writes")
    for read in _entries(member_paths, "reads"):
        yield from _entries(read, "readers")


def _is_position(line: object, column: object) -> bool:
    return type(line) is int and type(column) is int and line > 0 and column >= 0


def _move(positions: Iterable[object], mapper: LineMapper, asset_url: str) -> None:
    """Map each position of the file once; one that names another file is that file's own."""
    moved: dict[int, object] = {}  # keeps the objects alive, so that an id stays one object's
    for position in positions:
        if (
            isinstance(position, dict) and id(position) not in moved
            and position.get("asset_url", asset_url) == asset_url
            and _is_position(position.get("line"), position.get("column"))
        ):
            moved[id(position)] = position
            position["line"], position["column"] = mapper.get_original(position["line"], position["column"])


def deliver_finding_positions(findings: Iterable[Finding], mapper: LineMapper) -> None:
    """Map the metadata positions of a file's own findings, in place and once per analysis."""
    by_asset: dict[str, list[object]] = {}
    for finding in findings:
        by_asset.setdefault(finding.evidence.file_url, []).extend(_metadata_positions(finding.metadata))
    for asset_url, positions in by_asset.items():
        _move(positions, mapper, asset_url)


def deliver_summary_positions(summary: dict[str, Any], member_paths: object, mapper: LineMapper) -> None:
    """Map the positions of a file's new link summary and of its member-path part, in place."""
    _move(_summary_positions(summary, member_paths), mapper, "")
    for module in _entries(summary, "modules"):
        for export in _entries(module, "exports"):
            leaves = export.get("leaves")
            for leaf in leaves if isinstance(leaves, list) else ():
                if isinstance(leaf, list) and len(leaf) == 4 and _is_position(leaf[2], leaf[3]):
                    leaf[2:] = mapper.get_original(leaf[2], leaf[3])
