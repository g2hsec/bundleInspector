"""Bulk replay material for a report's HTTP requests and the RPC operations they carry.

Generation only. Nothing in this module performs, schedules, or authorizes a request: it turns
the request model analysis already recorded (``request_reconstruction``, or the legacy
``request_contract`` -- see :mod:`bundleInspector.reporter.poc`) into text an operator runs
deliberately, one file per scan target. A scanner that fired a report's requests back at a live
site in bulk would be a load generator pointed at someone's production, so the capability is not
built.

Three properties the emitted material must keep, in order of importance:

* **No credential is written into it.** A session reaches a replay through an environment
  variable reference, never a literal. The material is a file an operator may share or commit,
  and a report already holds raw values since the 2026-11-20 masking removal -- the answer to
  that is to stop *new* artifacts from widening the surface, not to copy the values again. A
  credential-class header whose value analysis did resolve is referenced the same way, with a
  comment saying the report holds the literal.
* **A partial contract never reads as a complete request.** ``request_reconstruction`` keeps a
  member analysis could not resolve as a named ``{{name}}`` placeholder; in the legacy
  ``request_contract`` of an older report, one unresolvable member of a request init discards that
  init's headers and body. So every emitted request carries its own confidence and notes,
  unresolved parts stay visible ``{{name}}`` placeholders, and a request whose verb or URL analysis
  did not establish is written commented out, every line of it.
* **Nothing is attributed to a target it did not come from.** Findings group by the
  ``target_ids`` attribution the report carries; those with none are written to their own file.
  Each target's file uses the first established URL attributed to that target (README §4.3
  order); an estimated base candidate is listed, never used.
"""

from __future__ import annotations

import json
from collections.abc import Iterator, Sequence
from dataclasses import dataclass, replace

from bundleInspector.reporter.poc import (
    ESTABLISHED_METHODS,
    NamedValue,
    RequestModel,
    iter_endpoint_requests,
    render_request,
    request_url,
    select_url_index,
)
from bundleInspector.storage.models import Finding, Report

COOKIE_ENV = "BI_REPLAY_COOKIE"
TOKEN_ENV = "BI_REPLAY_TOKEN"
UNATTRIBUTED_GROUP = "unattributed"

# One target's material stays reviewable by a person; a report that exceeds this says so in its
# own header rather than emitting a file nobody can audit.
MAX_REQUESTS_PER_GROUP = 2000

# Header names whose value is a credential wherever it came from. Matched case-insensitively
# against the contract's own header names.
_CREDENTIAL_HEADERS = frozenset({
    "authorization", "cookie", "proxy-authorization", "x-api-key", "api-key", "x-auth-token",
    "x-access-token", "x-session-token", "authentication", "x-amz-security-token",
})

# A path that identifies an RPC transport. Used only to decide whether to list the file's GraphQL
# operations beside a request, never to claim that a given operation is sent to it.
_RPC_PATH_HINTS = ("/graphql", "/gql", "/rpc", "/jsonrpc")

# How many alternative URLs and placeholders one request's comment lists before summarizing.
_MAX_LISTED = 8


@dataclass(frozen=True, slots=True)
class ReplayRequest:
    """One request's material, with everything needed to judge how complete it is."""

    finding_id: str
    url: str
    method: str
    confidence: str
    notes: tuple[str, ...]
    curl: str
    runnable: bool
    operations: tuple[str, ...]
    substituted_headers: tuple[str, ...]
    url_basis: str | None = None
    other_urls: tuple[str, ...] = ()
    estimated_urls: tuple[str, ...] = ()
    placeholders: tuple[str, ...] = ()


def _group_keys(finding: Finding) -> tuple[str, ...]:
    """The groups a finding's material belongs in, or the unattributed group."""
    ids = tuple(dict.fromkeys(finding.target_ids or ()))
    return ids or (UNATTRIBUTED_GROUP,)


def _is_rpc_url(url: str) -> bool:
    lowered = url.lower()
    return any(hint in lowered for hint in _RPC_PATH_HINTS)


def _file_operations(report: Report) -> dict[str, tuple[str, ...]]:
    """GraphQL operation signatures per asset URL.

    A `graphql_operation` finding records that a transport was attributed to the document, not
    which URL receives it, and a `graphql_document` records that no transport was attributed at
    all. Neither carries an endpoint, so the only honest linkage is the file, and the emitted
    comment says so.
    """
    per_file: dict[str, list[str]] = {}
    for finding in report.findings:
        if finding.value_type not in ("graphql_operation", "graphql_document"):
            continue
        signature = str(finding.extracted_value or "").strip()
        if not signature:
            continue
        attributed = finding.value_type == "graphql_operation"
        label = signature if attributed else f"{signature} (no transport attributed)"
        bucket = per_file.setdefault(finding.evidence.file_url, [])
        if label not in bucket:
            bucket.append(label)
    return {url: tuple(sorted(labels)) for url, labels in per_file.items()}


def _strip_credential_headers(
    model: RequestModel,
) -> tuple[RequestModel, tuple[tuple[str, str], ...]]:
    """Remove credential-class headers, returning each with the variable that replaces it.

    They are removed rather than rewritten in place because the curl renderer wraps every header
    in single quotes, which a shell does not expand -- a rewritten value would be sent as the
    literal text ``$BI_REPLAY_TOKEN``. They are re-added by ``_curl_line`` in double quotes.
    """
    kept: list[NamedValue] = []
    substituted: list[tuple[str, str]] = []
    for header in model.headers:
        lowered = header.name.lower()
        if lowered in _CREDENTIAL_HEADERS:
            substituted.append((header.name, COOKIE_ENV if lowered == "cookie" else TOKEN_ENV))
        else:
            kept.append(header)
    if not substituted:
        return model, ()
    return replace(model, headers=tuple(kept)), tuple(substituted)


def _curl_line(curl: str, substituted: Sequence[tuple[str, str]]) -> str:
    """The request's curl line, with the operator's session added by reference.

    A request that named no credential header still gets ``-b "$BI_REPLAY_COOKIE"``: replaying an
    authenticated request is the point, and a session the operator exports is the only credential
    this material may carry. Double quotes so the shell expands the variable; the value never
    appears in the file.
    """
    flags = [f'-H "{name}: ${variable}"' for name, variable in substituted]
    if not any(name.lower() == "cookie" for name, _ in substituted):
        flags.append(f'-b "${COOKIE_ENV}"')
    head, _, tail = curl.partition(" ")
    return " ".join([head, *flags, tail]) if tail else curl


def _replay_request(
    finding: Finding,
    model: RequestModel,
    operations_by_file: dict[str, tuple[str, ...]],
    preferred_target_ids: Sequence[str],
) -> ReplayRequest:
    """One finding's material for a file whose target is ``preferred_target_ids``."""
    safe, substituted = _strip_credential_headers(model)
    index = select_url_index(safe.urls, preferred_target_ids)
    selected = safe.urls[index] if index >= 0 else None
    selected_url = selected.url if selected is not None else None
    url = request_url(safe, url=selected_url)
    curl = render_request(safe, "curl", url=selected_url)
    method = safe.method
    others = [item for position, item in enumerate(safe.urls) if position != index]
    return ReplayRequest(
        finding_id=finding.id,
        url=url,
        method=method,
        # Runnable only with an established verb and an established, placeholder-free URL.
        # A placeholder elsewhere (a body member, a header value) is still a request worth
        # sending; it is listed in the request's comment instead.
        runnable=(
            method.upper() in ESTABLISHED_METHODS and selected is not None and "{{" not in url
        ),
        confidence=safe.overall_confidence,
        notes=safe.notes,
        curl=_curl_line(curl, substituted),
        operations=(
            operations_by_file.get(finding.evidence.file_url, ()) if _is_rpc_url(url) else ()
        ),
        substituted_headers=tuple(name for name, _ in substituted),
        url_basis=selected.basis if selected is not None else None,
        other_urls=tuple(item.url for item in others if not item.estimated),
        estimated_urls=tuple(item.url for item in others if item.estimated),
        # Only the tokens this request's own line still carries: one inside a credential header
        # the environment variable replaced is not left for the operator to fill.
        placeholders=tuple(
            f"{item.token} ({item.reason})" for item in safe.placeholders if item.token in curl
        ),
    )


def _preferred_targets(group: str) -> tuple[str, ...]:
    return () if group == UNATTRIBUTED_GROUP else (group,)


def iter_replay_requests(report: Report) -> Iterator[tuple[tuple[str, ...], ReplayRequest]]:
    """Yield every replayable request's material with the groups it belongs in.

    The material shown is for the finding's first group; :func:`build_replay_bundle` renders
    each group's own URL choice.
    """
    operations_by_file = _file_operations(report)
    for finding, model in iter_endpoint_requests(report):
        groups = _group_keys(finding)
        yield groups, _replay_request(
            finding, model, operations_by_file, _preferred_targets(groups[0]),
        )


def _one_line(text: str) -> str:
    """``text`` for a single comment line: a line break inside a value is shown, not obeyed."""
    return text.replace("\r", "\\r").replace("\n", "\\n")


def _listed(values: Sequence[str]) -> list[str]:
    shown = [f"#       {_one_line(value)}" for value in values[:_MAX_LISTED]]
    if len(values) > _MAX_LISTED:
        shown.append(f"#       ... and {len(values) - _MAX_LISTED} more in the report")
    return shown


def _group_label(report: Report, group: str) -> str:
    for target in report.targets:
        if target.id == group:
            return f"{target.origin} ({target.status})"
    return "requests attributed to no target"


def _render_group(report: Report, group: str, requests: Sequence[ReplayRequest]) -> str:
    """One target's shell material: a header stating its terms, then each request."""
    shown = list(requests[:MAX_REQUESTS_PER_GROUP])
    omitted = len(requests) - len(shown)
    lines = [
        "#!/bin/sh",
        "# BundleInspector replay material -- generated, inert, and not run by the scanner.",
        f"# Group: {group} -- {_group_label(report, group)}",
        f"# Requests: {len(shown)}" + (f" ({omitted} omitted past the generation bound)" if omitted else ""),
        "#",
        "# Before running anything here:",
        f"#   export {COOKIE_ENV}='<your own session cookie header>'",
        f"#   export {TOKEN_ENV}='<your own bearer/API token>'",
        "# No credential value is written into this file. Credential-class headers that analysis",
        "# did resolve are referenced through those variables too; the report holds the literals.",
        "#",
        "# Each request states the confidence analysis had in its contract. A `{{name}}` is a",
        "# placeholder for a value analysis did not resolve, never a value. In a report written",
        "# before request reconstruction, one unresolvable member of a request init discards that",
        "# init's headers and body, so a `low` request there is an endpoint, not a reconstructed call.",
        "# Run these only against a target you are authorized to test.",
        "",
        # `set -u` and no `set -e`: an unexported session variable must stop the run and say so,
        # but one endpoint refusing a connection must not discard the rest of the material.
        "set -u",
        "",
    ]
    for index, request in enumerate(shown, start=1):
        lines.append(f"# [{index}] {_one_line(request.method)} {_one_line(request.url)}")
        lines.append(f"#     finding: {request.finding_id}   contract confidence: {request.confidence}")
        if request.url_basis is not None:
            lines.append(f"#     URL basis: {request.url_basis}")
        for note in request.notes:
            lines.append(f"#     note: {_one_line(note)}")
        if request.other_urls:
            lines.append("#     other URLs analysis established for this request:")
            lines.extend(_listed(request.other_urls))
        if request.estimated_urls:
            lines.append("#     estimated base candidates, not established -- verify before use:")
            lines.extend(_listed(request.estimated_urls))
        if request.placeholders:
            lines.append("#     placeholders to fill:")
            lines.extend(_listed(request.placeholders))
        if request.substituted_headers:
            lines.append(
                "#     referenced through the environment instead of a literal: "
                + ", ".join(request.substituted_headers)
            )
        if request.operations:
            lines.append(
                "#     RPC operations in the same file. Analysis attributed none of them to this"
                " URL, so which request sends which is not established:"
            )
            for operation in request.operations:
                lines.append(f"#       {operation}")
        if request.runnable:
            lines.append(request.curl)
        else:
            lines.append(
                "#     not run: the contract did not establish this request's verb or target, so"
                " the line below is an inventory entry, not a call. Complete it yourself."
            )
            # Every line, so a quoted value with a line break cannot leave a runnable line.
            lines.extend(f"# {line}" for line in request.curl.split("\n"))
        lines.append("")
    return "\n".join(lines)


def build_replay_bundle(report: Report) -> dict[str, str]:
    """Return the material's file name to contents, deterministically.

    A request attributed to several targets appears in each of their files: a script two sites
    share really is reachable from both, and a per-target file that silently omitted it would
    understate that site's surface.
    """
    operations_by_file = _file_operations(report)
    grouped: dict[str, list[ReplayRequest]] = {}
    for finding, model in iter_endpoint_requests(report):
        for group in _group_keys(finding):
            grouped.setdefault(group, []).append(_replay_request(
                finding, model, operations_by_file, _preferred_targets(group),
            ))
    if not grouped:
        return {}

    files = {
        f"replay-{group}.sh": _render_group(report, group, requests)
        for group, requests in sorted(grouped.items())
    }
    manifest = {
        "schema_version": 1,
        "report_id": report.id,
        "generated_requests": sum(len(requests) for requests in grouped.values()),
        "environment": {"cookie": COOKIE_ENV, "token": TOKEN_ENV},
        "groups": [
            {
                "group": group,
                "label": _group_label(report, group),
                "requests": len(requests),
                "emitted": min(len(requests), MAX_REQUESTS_PER_GROUP),
                "confidence_counts": {
                    level: sum(1 for request in requests if request.confidence == level)
                    for level in sorted({request.confidence for request in requests})
                },
                "rpc_requests": sum(1 for request in requests if request.operations),
                "runnable": sum(1 for request in requests if request.runnable),
            }
            for group, requests in sorted(grouped.items())
        ],
    }
    files["replay-manifest.json"] = json.dumps(manifest, indent=2, sort_keys=True) + "\n"
    return files


__all__ = [
    "COOKIE_ENV",
    "MAX_REQUESTS_PER_GROUP",
    "TOKEN_ENV",
    "UNATTRIBUTED_GROUP",
    "ReplayRequest",
    "build_replay_bundle",
    "iter_replay_requests",
]
