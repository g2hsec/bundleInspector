"""Completion-order durable finding pages with input-order report replay."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Callable, Sequence
from itertools import chain
from typing import Any, cast

from bundleInspector.core.asset_executor import WorkerFailure
from bundleInspector.core.remote_asset_lifetime import SourceMapSnapshotReference
from bundleInspector.normalizer.line_mapping import LineMapper
from bundleInspector.normalizer.sourcemap import SourceMapInfo
from bundleInspector.storage.analysis_finding_journal import JournalFindings
from bundleInspector.storage.models import (
    ANALYSIS_FINDING_JOURNAL_MAX_BLOCKS,
    AnalysisFindingBlock,
    JSAsset,
    PipelineCheckpoint,
)

GROUPS_KEY = "remote_analysis_finding_groups_v1"
_LEGACY_FIELDS = {"order", "counts", "prefix_count"}
_BOUND_FIELDS = _LEGACY_FIELDS | {"binding_schema", "inputs", "finding_blocks"}
_MAX_BINDING_BYTES = 16 * 1024 * 1024


def analysis_input_bindings(
    assets: list[JSAsset], line_mappers: dict | None = None, sourcemaps: dict | None = None,
) -> dict[str, str | None]:
    """Fingerprint the actual analysis inputs, excluding bodies and parse outputs.

    Original/normalized hashes bind source bytes. The complete mapper or map
    snapshot binds virtual-source and evidence mapping input. Unsupported or
    oversized metadata disables selective reuse, never the analysis itself.
    """
    result: dict[str, str | None] = {}
    for asset in assets:
        result[asset.id] = None
        mapper = (line_mappers or {}).get(asset.content_hash)
        sourcemap = (sourcemaps or {}).get(asset.content_hash)
        if (
            type(asset) is not JSAsset or (mapper is not None and type(mapper) is not LineMapper)
            or (sourcemap is not None and type(sourcemap) not in (SourceMapInfo, SourceMapSnapshotReference))
            or not asset.content_hash
        ):
            continue
        try:
            value = {
                "schema": "remote-analysis-input-v1",
                "asset": asset.model_dump(mode="json", exclude={
                    "content", "sourcemap_content", "parse_success", "parse_errors", "ast_hash", "parser_used",
                }),
                "mapper": mapper.to_dict() if mapper is not None else None,
                "sourcemap": sourcemap.to_dict() if sourcemap is not None else None,
            }
            digest, size = hashlib.sha256(), 0
            for chunk in json.JSONEncoder(sort_keys=True, separators=(",", ":"), allow_nan=False).iterencode(value):
                encoded = chunk.encode("utf-8")
                size += len(encoded)
                if size > _MAX_BINDING_BYTES:
                    break
                digest.update(encoded)
            else:
                result[asset.id] = digest.hexdigest()
        except (TypeError, ValueError, RecursionError):
            continue
    return result


def _group_state(checkpoint: PipelineCheckpoint | None) -> dict | None:
    state = checkpoint.stage_state.get(GROUPS_KEY) if checkpoint is not None else None
    if state is None:
        return None
    if (
        type(state) is not dict or set(state) not in (_LEGACY_FIELDS, _BOUND_FIELDS)
        or type(state["order"]) is not list or type(state["counts"]) is not dict
        or type(state["prefix_count"]) is not int or state["prefix_count"] < 0
        or any(type(key) is not str for key in state["order"])
        or len(set(state["order"])) != len(state["order"])
        or any(type(key) is not str for key in state["counts"])
        or any(type(count) is not int or count < 0 for count in state["counts"].values())
    ):
        raise WorkerFailure("remote_analysis_checkpoint_groups_invalid")
    if not state["counts"].keys() <= set(state["order"]):
        raise WorkerFailure("remote_analysis_checkpoint_groups_invalid")
    if set(state) == _BOUND_FIELDS and (
        type(state["binding_schema"]) is not int or state["binding_schema"] != 1
        or type(state["inputs"]) is not dict or state["inputs"].keys() != state["counts"].keys()
        or any(value is not None and (
            type(value) is not str or len(value) != 64 or any(c not in "0123456789abcdef" for c in value)
        ) for value in state["inputs"].values())
        or type(state["finding_blocks"]) is not list
        or len(state["finding_blocks"]) > ANALYSIS_FINDING_JOURNAL_MAX_BLOCKS
    ):
        raise WorkerFailure("remote_analysis_checkpoint_groups_invalid")
    return state


def raw_group_checkpoint(checkpoint: PipelineCheckpoint) -> PipelineCheckpoint | None:
    """Select authenticated raw pages even after report rows were transformed.

    The caller must use the native FindingStore reader to authenticate every
    page before reuse. This validates descriptors with the ordinary checkpoint
    quotas; it grants no authority to an unauthenticated checkpoint.
    """
    state = _group_state(checkpoint)
    if state is None or set(state) != _BOUND_FIELDS or state["prefix_count"]:
        return None
    try:
        blocks = [AnalysisFindingBlock.model_validate(item) for item in state["finding_blocks"]]
        if (
            sum(block.count for block in blocks) != sum(state["counts"].values())
            or len({block.generation for block in blocks}) != len(blocks)
        ):
            raise ValueError("group block counts are inconsistent")
        offset = 0
        for key in state["order"]:
            count, found = state["counts"].get(key, 0), 0
            while found < count and offset < len(blocks):
                found += blocks[offset].count
                offset += 1
            if found != count:
                raise ValueError("group boundary splits a finding block")
        result = checkpoint.model_copy(update={
            "schema_version": 3, "findings": [], "finding_blocks": blocks,
            "terminal_analysis_snapshot": None,
        })
        cast(Callable[[], PipelineCheckpoint], result._body_encoding_matches_schema)()
        return result
    except (TypeError, ValueError) as exc:
        raise WorkerFailure("remote_analysis_checkpoint_groups_invalid") from exc


def reusable_group_hashes(
    checkpoint: PipelineCheckpoint, assets: list[JSAsset], bindings: dict[str, str | None],
) -> set[str] | None:
    """Return only completed groups with the same ordered inputs, or no proof."""
    state = _group_state(checkpoint)
    if (
        state is None or set(state) != _BOUND_FIELDS or state["prefix_count"]
        or state["order"] != [asset.id for asset in assets]
        or len({asset.content_hash for asset in assets}) != len(assets)
    ):
        return None
    completed = set(checkpoint.stage_state.get("analyze_complete_hashes", []))
    return {
        asset.content_hash for asset in assets
        if asset.content_hash in completed and asset.id in state["counts"]
        and bindings.get(asset.id) is not None and state["inputs"].get(asset.id) == bindings[asset.id]
        and asset.parse_success and not asset.parse_errors
    }


class RemoteFindingGroups:
    """Retain descriptors only; a callback never holds another asset's findings.

    The optional prefix is an earlier format's already-committed finding order.
    New results carry explicit asset ownership, including virtual source findings
    whose evidence hash cannot be used to infer the originating asset.
    """

    def __init__(
        self, assets: list[JSAsset], source: JournalFindings,
        checkpoint: PipelineCheckpoint | None, completed_hashes: set[str],
        *, input_bindings: dict[str, str | None] | None = None,
    ) -> None:
        self.journal = source.journal
        self.order = [asset.id for asset in assets]
        self.known_ids = set(self.order)
        self.groups: dict[str, JournalFindings] = {}
        self.inputs = dict(input_bindings) if input_bindings is not None else analysis_input_bindings(assets)
        self.prefix = JournalFindings(self.journal)
        if len(self.known_ids) != len(self.order):
            raise WorkerFailure("remote_analysis_group_identity_invalid")
        state = _group_state(checkpoint)
        if state is None:
            self.prefix = source
            return
        if (
            len(state["order"]) != len(self.order)
            or set(state["order"]) != self.known_ids
            or state["prefix_count"] + sum(state["counts"].values()) != len(source)
        ):
            raise WorkerFailure("remote_analysis_checkpoint_groups_invalid")
        blocks = source.blocks
        if set(state) == _BOUND_FIELDS:
            if state["order"] != self.order:
                raise WorkerFailure("remote_analysis_checkpoint_groups_invalid")
            expected = [block.model_dump(mode="json") for block in blocks]
            if expected != state["finding_blocks"]:
                raise WorkerFailure("remote_analysis_checkpoint_groups_invalid")
        offset = 0

        def take(count: int) -> JournalFindings:
            nonlocal offset
            start, found = offset, 0
            while found < count and offset < len(blocks):
                found += blocks[offset].count
                offset += 1
            if found != count:
                raise WorkerFailure("remote_analysis_checkpoint_groups_invalid")
            return JournalFindings(self.journal, blocks[start:offset])

        self.prefix = take(state["prefix_count"])
        completed_ids = {asset.id for asset in assets if asset.content_hash in completed_hashes}
        for key in state["order"]:
            if key in state["counts"]:
                group = take(state["counts"][key])
                if key in completed_ids:
                    prior_input = state["inputs"].get(key) if set(state) == _BOUND_FIELDS else None
                    if prior_input is not None and prior_input != self.inputs.get(key):
                        raise WorkerFailure("remote_analysis_checkpoint_groups_invalid")
                    self.groups[key] = group
                    # Never turn an older unbound group into source authority
                    # merely by opening it with today's asset metadata.
                    self.inputs[key] = prior_input
        if offset != len(blocks):
            raise WorkerFailure("remote_analysis_checkpoint_groups_invalid")

    def store(self, asset: JSAsset, findings: Sequence) -> None:
        if asset.id not in self.known_ids or asset.id in self.groups:
            raise WorkerFailure("remote_analysis_group_identity_invalid")
        group = JournalFindings(self.journal)
        group.extend(findings)
        self.groups[asset.id] = group

    def flattened(self) -> JournalFindings:
        return JournalFindings(self.journal, chain(
            self.prefix.blocks,
            (block for key in self.order if key in self.groups for block in self.groups[key].blocks),
        ))

    def checkpoint_state(self) -> dict[str, Any]:
        return {GROUPS_KEY: {
            "order": self.order,
            "counts": {key: len(self.groups[key]) for key in self.order if key in self.groups},
            "prefix_count": len(self.prefix),
            "binding_schema": 1,
            "inputs": {key: self.inputs.get(key) for key in self.order if key in self.groups},
            # Keep the raw snapshot across correlation/finalization replacing
            # the checkpoint's public/report finding blocks.
            "finding_blocks": [block.model_dump(mode="json") for block in self.flattened().blocks],
        }}
