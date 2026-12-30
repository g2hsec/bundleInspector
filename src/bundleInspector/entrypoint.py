"""Dispatch a command envelope, optionally inside a verified OS host boundary."""

from __future__ import annotations

import json
import subprocess
import sys
from collections.abc import Sequence
from dataclasses import replace
from pathlib import Path
from typing import TYPE_CHECKING, Any, cast

import click

from bundleInspector.utils.console_encoding import force_utf8_console
from bundleInspector.utils.process_tuning import tune_garbage_collection

if TYPE_CHECKING:
    from bundleInspector.core.command_host_boundary import HostBoundary
    from bundleInspector.core.command_host_windows import WindowsHostBoundary

_MIB = 1024 * 1024
_MAX_CONFIG_BYTES = _MIB
_MAX_PREFLIGHT_BYTES = 32 * 1024


class _BoundedCommand(click.Command):
    def parse_args(self, ctx: click.Context, args: list[str]) -> list[str]:
        try:
            return super().parse_args(ctx, args)
        except click.UsageError:
            raise click.UsageError("command_arguments_invalid", ctx) from None


def _cache_roots(config_path: Path | None, *, forbid_worker_cap: bool = False) -> tuple[Path, ...]:
    """Resolve a bounded config snapshot for path preflight; do not create directories.

    The child receives the original arguments and loads its own configuration.
    This preflight is not an immutable configuration handoff.
    """
    from bundleInspector.config import Config
    from bundleInspector.utils.yaml_loader import load_yaml

    default_config = Config()
    if config_path is None:
        config = default_config
    else:
        with config_path.open("rb") as handle:
            payload = handle.read(_MAX_CONFIG_BYTES + 1)
        if len(payload) > _MAX_CONFIG_BYTES:
            raise ValueError("command_config_invalid")
        content = payload.decode("utf-8-sig")
        data = load_yaml(content) if config_path.suffix in (".yaml", ".yml") else json.loads(content)
        config = Config.model_validate(data)
    if forbid_worker_cap and isinstance(config.performance.worker_memory_limit_mib, int):
        raise ValueError("command_nested_worker_limit_unavailable")
    return config.cache_dir, default_config.cache_dir, Path.cwd() / ".bundleInspector" / "cache"


def _child_options(arguments: tuple[str, ...]) -> dict[str, object]:
    """Consume actual CLI option shapes without callbacks, type conversion or execution.

    This helper is called by the bounded child. Using its real parser keeps option
    values, short clusters, repeated options
    and end-of-options handling identical without maintaining a second option list.
    """
    if not arguments or arguments[0] not in ("scan", "analyze"):
        raise ValueError("command_arguments_invalid")
    from bundleInspector.cli import main as cli_main

    command = cli_main.commands[arguments[0]]
    with click.Context(command, **command.context_settings) as context:
        options, _remaining, _order = command.make_parser(context).parse_args(list(arguments[1:]))
    if "job_id" in options:
        raise ValueError("command_arguments_invalid")
    return options


@click.command(
    "bounded", cls=_BoundedCommand,
    context_settings={"allow_interspersed_args": False},
)
@click.option("--memory-limit-mib", required=True, help="Command-tree memory limit in MiB (1–65536); Windows committed memory or Linux cgroup memory.")
@click.option("--cgroup-parent", help="Linux only: explicitly delegated cgroup-v2 parent; required on Linux.")
@click.option("--host-systemd-unit", help="Linux only: verify the systemd service that launched this supervisor under the requested limit.")
@click.option("--host-systemd-user", is_flag=True, help="Query the user service manager for --host-systemd-unit.")
@click.option("--host-windows-provider", help="Windows only: explicitly trusted native host executable path.")
@click.option("--host-windows-sha256", help="Windows only: independently provisioned SHA-256 of the trusted host executable.")
@click.option("--host-windows-channel", help="Windows only: inherited private channel supplied by the trusted native host.")
@click.option("--job-id", required=True, help="Explicit portable job identifier, injected once into the child command.")
@click.option("--status", "status_path", required=True, help="New diagnostic file outside the cache; parent directory must exist.")
@click.argument("command_args", nargs=-1, type=click.UNPROCESSED)
def bounded_command(
    memory_limit_mib: str, cgroup_parent: str | None, host_systemd_unit: str | None,
    host_systemd_user: bool, host_windows_provider: str | None, host_windows_sha256: str | None,
    host_windows_channel: str | None, job_id: str,
    status_path: str, command_args: tuple[str, ...],
) -> None:
    """Run scan or analyze under an explicit command-tree memory limit.

    Usage: bounded --memory-limit-mib N --job-id TOKEN --status PATH -- scan|analyze ...

    By default the supervisor and its bootstrap are outside the limit. Child interpreter,
    controller, browser and workers share the boundary. Windows joins at process
    creation; Linux requires pre-exec membership and rejects nested worker caps.
    Status is diagnostic; normal checkpoint/report authority remains unchanged.
    --host-systemd-unit also requires a verified pre-existing service boundary
    covering this supervisor from service exec. The wrapper never creates it.
    Windows strict mode requires all three --host-windows-* options and an
    independently trusted native provider that created this supervisor.
    """
    from bundleInspector.core.command_envelope import _CommandFailure, run_command
    from bundleInspector.core.command_status import CommandStatusError, CommandStatusFile
    from bundleInspector.storage.identifiers import validate_portable_component

    try:
        if not memory_limit_mib.isascii() or not memory_limit_mib.isdecimal():
            raise ValueError("command_arguments_invalid")
        limit_bytes = int(memory_limit_mib) * _MIB
        if not 0 < limit_bytes <= 65536 * _MIB:
            raise ValueError("command_arguments_invalid")
        validate_portable_component(job_id, label="job_id")
        linux = sys.platform == "linux"
        if linux:
            if (
                cgroup_parent is None or not cgroup_parent.startswith("/")
                or cgroup_parent == "/" or "\0" in cgroup_parent or "\\" in cgroup_parent
                or any(part in ("", ".", "..") for part in cgroup_parent.split("/")[1:])
            ):
                raise ValueError("command_arguments_invalid")
        elif cgroup_parent is not None:
            raise ValueError("command_arguments_invalid")
        if (host_systemd_user and not host_systemd_unit) or (host_systemd_unit is not None and not linux):
            raise ValueError("command_arguments_invalid")
        windows_host = (host_windows_provider, host_windows_sha256, host_windows_channel)
        if any(value is not None for value in windows_host):
            if (
                sys.platform != "win32" or not all(windows_host)
                or host_systemd_unit is not None or host_systemd_user
                or host_windows_channel is None
                or not host_windows_channel.isascii() or not host_windows_channel.isdecimal()
                or not 0 < int(host_windows_channel) < 2**64
            ):
                raise ValueError("command_arguments_invalid")
        if not command_args or command_args[0] not in ("scan", "analyze"):
            raise ValueError("command_arguments_invalid")
        child_argv = (sys.executable, "-m", "bundleInspector.bounded_child", job_id, *command_args)
        if any("\0" in argument for argument in child_argv) or len(subprocess.list2cmdline(child_argv)) > 32766:
            raise ValueError("command_arguments_invalid")
    except Exception:
        raise click.ClickException("command_arguments_invalid") from None

    status = None
    host_boundary: HostBoundary | WindowsHostBoundary | None = None
    if host_systemd_unit is not None:
        from bundleInspector.core.command_host_boundary import (
            HostBoundaryError,
            verify_systemd_host_boundary,
        )

        try:
            assert cgroup_parent is not None
            host_boundary = verify_systemd_host_boundary(
                host_systemd_unit, limit_bytes,
                cgroup_parent=cgroup_parent, user_manager=host_systemd_user,
            )
        except HostBoundaryError as error:
            click.echo(error.code, err=True)
            raise click.exceptions.Exit(1) from None
    elif host_windows_provider is not None:
        from bundleInspector.core.command_host_boundary import HostBoundaryError
        from bundleInspector.core.command_host_windows import verify_windows_host_boundary

        try:
            assert host_windows_sha256 is not None and host_windows_channel is not None
            host_boundary = verify_windows_host_boundary(
                host_windows_provider, host_windows_sha256, limit_bytes,
                channel_handle=int(host_windows_channel),
            )
        except HostBoundaryError as error:
            click.echo(error.code, err=True)
            raise click.exceptions.Exit(1) from None

    def ready(pid: int, payload: bytes) -> None:
        nonlocal status
        if status is not None:
            raise _CommandFailure("status_failed", "command_status_failed")
        try:
            roots = _decode_preflight(payload)
        except ValueError as error:
            code = "command_arguments_invalid" if str(error) == "command_arguments_invalid" else "command_start_failed"
            raise _CommandFailure("start_failed", code) from None
        try:
            status = CommandStatusFile(
                Path(status_path), job_id=job_id, command=command_args[0], limit_bytes=limit_bytes,
                forbidden_roots=roots,
                backend="linux-cgroup-v2" if linux else "windows-job-object",
                host_boundary_backend=host_boundary.backend if host_boundary is not None else None,
                host_memory_limit_bytes=host_boundary.limit_bytes if host_boundary is not None else None,
            )
            status.running(pid)
        except CommandStatusError:
            raise _CommandFailure("status_failed", "command_status_failed") from None

    backend_options: dict[str, Any] = {"cgroup_parent": cgroup_parent} if linux else {}
    if host_boundary is not None:
        backend_options["host_boundary"] = host_boundary
    outcome = None
    try:
        outcome = run_command(
            child_argv, limit_bytes,
            on_preflight=ready,
            **backend_options,
        )
    finally:
        if host_boundary is not None:
            try:
                host_boundary.close()
            except Exception:
                if outcome is None:
                    raise click.ClickException("command_cleanup_failed") from None
                outcome = replace(
                    outcome, status="cleanup_failed", code="command_cleanup_failed",
                    exit_code=None, cleanup_confirmed=False,
                )
    if status is not None:
        try:
            status.finished(outcome)
        except CommandStatusError:
            raise click.ClickException("command_status_failed") from None
    if outcome.status == "process_exited":
        if status is None:
            raise click.ClickException("command_start_failed")
        raise click.exceptions.Exit(cast(int, outcome.exit_code))
    click.echo(outcome.code, err=True)
    raise click.exceptions.Exit(130 if outcome.status == "cancelled" else 1)


def _decode_preflight(payload: bytes) -> tuple[Path, ...]:
    """Accept only a small private cache-root frame from the owned child."""
    def unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("command_preflight_invalid")
            result[key] = value
        return result

    try:
        if type(payload) is not bytes or not 0 < len(payload) <= _MAX_PREFLIGHT_BYTES:
            raise ValueError("command_preflight_invalid")
        record = json.loads(payload, object_pairs_hook=unique_object)
        if type(record) is not dict or record.get("schema_version") != "CommandPreflight/v1":
            raise ValueError("command_preflight_invalid")
        if set(record) == {"schema_version", "error"} and record["error"] == "command_arguments_invalid":
            raise ValueError("command_arguments_invalid")
        if set(record) != {"schema_version", "cache_roots"}:
            raise ValueError("command_preflight_invalid")
        roots = record["cache_roots"]
        if type(roots) is not list or len(roots) != 3 or any(
            type(root) is not str or not root or "\0" in root for root in roots
        ):
            raise ValueError("command_preflight_invalid")
        return tuple(Path(root) for root in roots)
    except ValueError:
        raise
    except Exception:
        raise ValueError("command_preflight_invalid") from None


def main(argv: Sequence[str] | None = None) -> None:
    """Keep normal CLI behavior and dispatch explicit bounded mode before parsing."""
    tune_garbage_collection()
    arguments = list(sys.argv[1:] if argv is None else argv)
    if arguments and arguments[0] == "bounded":
        # The CLI group sets the console up for its commands; this one is dispatched before it
        # (its eager `--help` prints before any callback runs).
        force_utf8_console()
        bounded_command.main(args=arguments[1:], prog_name="bundleInspector bounded")
    else:
        from bundleInspector.cli import main as cli_main

        cli_main(args=arguments, prog_name="bundleInspector")


if __name__ == "__main__":
    main()
