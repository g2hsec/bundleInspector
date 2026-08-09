"""CLI for creating a privileged-MCP config key and signing a startup payload."""

from __future__ import annotations

import argparse
import asyncio
import json
from pathlib import Path
from typing import Any

from bundleInspector.mcp_server.privileged.config_security import (
    create_config_key,
    write_signed_config,
)
from bundleInspector.mcp_server.privileged.startup_config import (
    PrivilegedStartupConfig,
    materialize_startup_config_bindings,
    validate_startup_payload_schema_version,
)
from bundleInspector.storage.atomic import atomic_read_bytes


def _load_payload(path: Path, *, master_config_key: bytes) -> dict[str, Any]:
    payload = json.loads(atomic_read_bytes(path))
    if not isinstance(payload, dict):
        raise ValueError("startup payload must be a JSON object")
    validate_startup_payload_schema_version(payload)
    profile = PrivilegedStartupConfig.model_validate(payload)
    return asyncio.run(
        materialize_startup_config_bindings(
            profile,
            master_config_key=master_config_key,
        )
    ).model_dump(mode="json")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="command", required=True)
    init_key = subparsers.add_parser("init-key")
    init_key.add_argument("--key", type=Path, required=True)
    sign = subparsers.add_parser("sign")
    sign.add_argument("--key", type=Path, required=True)
    sign.add_argument("--input", type=Path, required=True)
    sign.add_argument("--output", type=Path, required=True)
    args = parser.parse_args(argv)

    if args.command == "init-key":
        create_config_key(args.key)
        return 0
    key = create_config_key(args.key)
    write_signed_config(
        _load_payload(args.input, master_config_key=key),
        path=args.output,
        key=key,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
