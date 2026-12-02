"""
Render a replayable PoC (curl + fetch) from an endpoint's `request_contract` metadata (enh3).

Preserve extracted literals, including credential values. Placeholders describe only values
that the analysis could not resolve. Rendering does not execute the generated commands.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterator
from typing import Any

from bundleInspector.core.finding_semantics import (
    replayable_http_request_contract,
)
from bundleInspector.storage.models import Finding, Report

_SKELETON = {"string": "<string>", "number": 0, "boolean": False, "null": None,
             "array": [], "object": {}}


def _shell_q(s: Any) -> str:
    return "'" + str(s).replace("'", "'\\''") + "'"


def _fuzz_url(url: str) -> str:
    return re.sub(r"\$\{[^}]{0,1024}\}", "FUZZ", url or "")


def _skeleton(shape: dict) -> str:
    obj = {k: _SKELETON.get(t, "<value>") for k, t in (shape or {}).items() if k != "__truncated__"}
    return json.dumps(obj)


def build_curl(contract: dict) -> str:
    method = contract.get("method", "GET")
    parts = ["curl"]
    if method != "GET":
        parts += ["-X", method]
    headers = contract.get("headers") or {}
    for name, value in headers.items():
        parts += ["-H", _shell_q(f"{name}: {value}")]
    body = contract.get("body") or {}
    kind = body.get("kind")
    raw_preview = body.get("raw_preview")
    if isinstance(raw_preview, str):
        if kind == "json" and not any(k.lower() == "content-type" for k in headers):
            parts += ["-H", _shell_q("Content-Type: application/json")]
        parts += ["--data", _shell_q(raw_preview)]
    elif kind == "json":
        if not any(k.lower() == "content-type" for k in headers):
            parts += ["-H", _shell_q("Content-Type: application/json")]
        parts += ["--data", _shell_q(_skeleton(body.get("shape") or {}))]
    elif kind == "urlencoded":
        pairs = "&".join(f"{k}=<{t}>" for k, t in (body.get("shape") or {}).items() if k != "__truncated__")
        parts += ["--data", _shell_q(pairs or "<body>")]
    elif kind == "form":
        for key in (body.get("shape") or {}):
            if key != "__truncated__":
                parts += ["-F", _shell_q(f"{key}=<value>")]
    elif kind == "raw":
        parts += ["--data", _shell_q("<body>")]
    parts += [_shell_q(_fuzz_url(contract.get("url", "")))]
    return " ".join(parts)


def build_fetch(contract: dict) -> str:
    method = contract.get("method", "GET")
    url = _fuzz_url(contract.get("url", ""))
    headers = contract.get("headers") or {}
    body = contract.get("body") or {}
    fields = []
    if method != "GET":
        fields.append(f'method: "{method}"')
    if headers:
        fields.append("headers: " + json.dumps(headers))
    raw_preview = body.get("raw_preview")
    if isinstance(raw_preview, str):
        fields.append("body: " + json.dumps(raw_preview))
    elif body.get("kind") == "json":
        fields.append(f"body: JSON.stringify({_skeleton(body.get('shape') or {})})")
    elif body.get("kind") == "urlencoded":
        pairs = "&".join(
            f"{k}=<{t}>" for k, t in (body.get("shape") or {}).items() if k != "__truncated__"
        )
        fields.append("body: " + json.dumps(pairs or "<body>"))
    elif body.get("kind") in ("raw", "form"):
        fields.append('body: "<body>"')
    if fields:
        return f'fetch({json.dumps(url)}, {{ {", ".join(fields)} }})'
    return f'fetch({json.dumps(url)})'


def build_poc(contract: dict[str, Any]) -> dict[str, str]:
    return {"curl": build_curl(contract), "fetch": build_fetch(contract)}


def iter_endpoint_contracts(report: Report) -> Iterator[tuple[Finding, dict[str, Any]]]:
    for finding in report.findings:
        contract = replayable_http_request_contract(finding)
        if contract is not None:
            yield finding, contract
