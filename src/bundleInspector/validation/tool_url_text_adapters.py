"""Bounded offline parsing of the pinned LinkFinder CLI's lossless subset.

Upstream cli_output HTML-escapes links, drops non-ASCII characters, and emits no
filename. One verified ASCII input is therefore required. This adapter neither
runs the tool nor turns regex literals into request/route semantics.
"""

from __future__ import annotations

import hashlib
import html
from pathlib import Path
from typing import Literal

from pydantic import StrictBool, model_validator

from bundleInspector.validation.tool_comparison import _ClosedModel
from bundleInspector.validation.tool_output_adapters import (
    MAX_OUTPUT_BYTES,
    MAX_RECORDS,
    AdaptedEndpoints,
    EndpointRecordV1,
)

LINKFINDER_REVISION = "1debac5dace4724fd6187c06f133578dae51c86f"
LINKFINDER_ADAPTER = "linkfinder-ascii-single-cli-v1"
JSFINDER_REVISION = "d70ab9bc5221e016c08cffaf0d9ac79646c90645"
JSFINDER_LOCAL_UNSUPPORTED = "jsfinder_has_no_offline_javascript_input_mode"
MAX_SOURCE_BYTES = 64 * 1024 * 1024


class LinkFinderFlagsV1(_ClosedModel):
    schema_revision: Literal["linkfinder-flags-v1"]
    input_mode: Literal["single-local-file"]
    output: Literal["cli"]
    domain: StrictBool
    burp: StrictBool
    regex: None

    @model_validator(mode="after")
    def local_unfiltered(self) -> LinkFinderFlagsV1:
        if self.domain or self.burp:
            raise ValueError("linkfinder_requires_single_local_unfiltered_input")
        return self


def linkfinder_adapter_implementation_sha256() -> str:
    return hashlib.sha256(Path(__file__).read_bytes()).hexdigest()


def adapt_linkfinder_urls(
    data: bytes, sources: dict[str, str], *, flags: LinkFinderFlagsV1 | dict,
    source_bytes: bytes,
) -> AdaptedEndpoints:
    """Preserve literal candidates and exact HTML escaping, with no URL rewriting."""
    LinkFinderFlagsV1.model_validate(flags)
    if len(sources) != 1:
        raise ValueError("linkfinder_requires_single_source")
    if len(data) > MAX_OUTPUT_BYTES or len(source_bytes) > MAX_SOURCE_BYTES:
        raise ValueError("tool_output_or_source_size_limit")
    source_hash = next(iter(sources.values()))
    if hashlib.sha256(source_bytes).hexdigest() != source_hash:
        raise ValueError("linkfinder_source_hash_mismatch")
    try:
        source = source_bytes.decode("ascii")
        output = data.decode("ascii")
    except UnicodeDecodeError:
        raise ValueError("linkfinder_nonascii_loss_not_supported") from None
    if output and not output.endswith("\n"):
        raise ValueError("linkfinder_unterminated_output")
    records: list[EndpointRecordV1] = []
    # splitlines would also treat other controls as record delimiters, unlike print.
    for line in output.split("\n")[:-1]:
        if line.endswith("\r"):
            line = line[:-1]
        if not line or any(ord(character) < 32 or ord(character) == 127 for character in line):
            raise ValueError("linkfinder_invalid_output_line")
        if len(records) >= MAX_RECORDS:
            raise ValueError("tool_output_record_limit")
        url = html.unescape(line)
        if html.escape(url) != line:
            raise ValueError("linkfinder_noncanonical_html_escaping")
        # Literal text must belong to the frozen input. This also rejects split
        # multiline matches and common stdout diagnostics without inventing URLs.
        if not any(quote + url + quote in source for quote in ('"', "'")):
            raise ValueError("linkfinder_literal_not_in_frozen_source")
        records.append(EndpointRecordV1(
            source_sha256=source_hash, url=url,
            semantic_kind="literal_candidate", producer_kind="regex_literal",
            method=None, query_parameters=None, body_parameters=None,
        ))
    return AdaptedEndpoints(tuple(records), (), metric_capabilities=())
