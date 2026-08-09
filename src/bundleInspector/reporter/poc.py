"""
Render a replayable PoC (curl + fetch) from an endpoint's `request_contract` metadata (enh3).

Sensitive header/param values are already redacted at extraction time, so PoC output never
carries live credentials -- it emits placeholders (<REDACTED_*>, FUZZ, <string>) for the tester
to fill in.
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
    if kind == "json":
        if not any(k.lower() == "content-type" for k in headers):
            parts += ["-H", _shell_q("Content-Type: application/json")]
        parts += ["--data", _shell_q(_skeleton(body.get("shape") or {}))]
    elif kind == "urlencoded":
        pairs = "&".join(f"{k}=<{t}>" for k, t in (body.get("shape") or {}).items() if k != "__truncated__")
        # Never emit the resolved literal body (raw_preview) -- it can carry a hardcoded credential
        # the secret detector did not flag. Use placeholders the tester fills in (module guarantee).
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
    if body.get("kind") == "json":
        fields.append(f"body: JSON.stringify({_skeleton(body.get('shape') or {})})")
    elif body.get("kind") == "urlencoded":
        # Placeholders only -- never the resolved literal body (see build_curl note).
        pairs = "&".join(
            f"{k}=<{t}>" for k, t in (body.get("shape") or {}).items() if k != "__truncated__"
        )
        fields.append("body: " + json.dumps(pairs or "<body>"))
    elif body.get("kind") in ("raw", "form"):
        fields.append('body: "<body>"')
    if fields:
        return f'fetch("{url}", {{ {", ".join(fields)} }})'
    return f'fetch("{url}")'


def build_poc(contract: dict[str, Any]) -> dict[str, str]:
    return {"curl": build_curl(contract), "fetch": build_fetch(contract)}


def iter_endpoint_contracts(report: Report) -> Iterator[tuple[Finding, dict[str, Any]]]:
    for finding in report.findings:
        contract = replayable_http_request_contract(finding)
        if contract is not None:
            yield finding, contract
