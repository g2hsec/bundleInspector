"""Validate CLI/config inside the command boundary, then await supervisor ACK."""

from __future__ import annotations

import json
import sys
from pathlib import Path


def _prepare(arguments: tuple[str, ...]) -> tuple[tuple[str, ...], bytes]:
    from bundleInspector.entrypoint import _cache_roots, _child_options
    from bundleInspector.storage.identifiers import validate_portable_component

    job_id, *command = arguments
    validate_portable_component(job_id, label="job_id")
    options = _child_options(tuple(command))
    config_path = options.get("config_file")
    roots = _cache_roots(
        None if config_path is None else Path(str(config_path)),
        forbid_worker_cap=sys.platform == "linux",
    )
    child = (command[0], "--job-id", job_id, *command[1:])
    payload = json.dumps({
        "schema_version": "CommandPreflight/v1",
        "cache_roots": [str(root) for root in roots],
    }, ensure_ascii=True, separators=(",", ":")).encode("ascii")
    return child, payload


def main(argv: list[str] | None = None) -> None:
    from bundleInspector.core.command_startup import exchange_preflight, privatize_child_endpoints

    arguments = list(sys.argv[1:] if argv is None else argv)
    if len(arguments) < 4:
        raise SystemExit(1)
    read_token, write_token = arguments[-2:]
    try:
        privatize_child_endpoints(read_token, write_token)
    except BaseException:
        raise SystemExit(1) from None
    try:
        child, payload = _prepare(tuple(arguments[:-2]))
    except BaseException:
        child = None
        payload = b'{"schema_version":"CommandPreflight/v1","error":"command_arguments_invalid"}'
    try:
        exchange_preflight(payload, read_token, write_token)
    except BaseException:
        raise SystemExit(1) from None
    if child is None:
        raise SystemExit(1)
    from bundleInspector.cli import main as cli_main

    cli_main(args=list(child), prog_name="bundleInspector")


if __name__ == "__main__":
    main()
