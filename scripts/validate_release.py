"""Observe installed wheel identity, assemble release evidence, or rehearse rollback.

Run identity with the installed environment's Python and -I -B, from outside the
checkout, after pip install --no-compile. Bytecode is deliberately not admitted.
Rollback accepts explicit trusted wheels and a hash-bound fixture probe;
it never accepts an existing user cache. See the module's public API docstrings
for ReleasePlan/v2 and RollbackProbe/v1 contracts. A v2 plan requires the exact
full resolved JSON configuration, candidate-matching native schema, and a runtime
receipt whose engine digest matches the candidate wheel. Sparse configuration
files cannot establish this binding. Only receipt loads the trusted local native
schema; identity and rollback retain their standalone observer. All output paths
must be new. Existing v1 evidence is preserved but cannot be assembled anew.
"""

from __future__ import annotations

import argparse
import importlib.util
import sys
from pathlib import Path


def _observer():
    path = Path(__file__).resolve().parents[1] / "src/bundleInspector/validation/release_evidence.py"
    spec = importlib.util.spec_from_file_location("_release_observer", path)
    if spec is None or spec.loader is None:
        raise RuntimeError("release_observer_unavailable")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    identity = commands.add_parser("identity", help="Verify this interpreter's installed wheel")
    identity.add_argument("--wheel", type=Path, required=True)
    identity.add_argument("--source-root", type=Path)
    receipt = commands.add_parser("receipt", help="Assemble bound evidence without release approval")
    receipt.add_argument("--wheel", type=Path, required=True)
    receipt.add_argument("--source-root", type=Path, required=True)
    receipt.add_argument("--plan", type=Path, required=True)
    receipt.add_argument("--identity", type=Path)
    receipt.add_argument("--rollback", type=Path)
    rollback = commands.add_parser("rollback", help="Rehearse explicit wheels on private fixture data")
    for role in ("candidate", "prior"):
        rollback.add_argument(f"--{role}-wheel", type=Path, required=True)
        rollback.add_argument(f"--{role}-sha256", required=True)
    rollback.add_argument("--probe-script", type=Path, required=True)
    rollback.add_argument("--probe-sha256", required=True)
    rollback.add_argument("--workspace", type=Path, required=True)
    rollback.add_argument("--wheelhouse", type=Path)
    rollback.add_argument("--timeout", type=int, default=60)
    probe = commands.add_parser("fixture-probe", help="Export the native synthetic report fixture probe")
    for command in (identity, receipt, rollback, probe):
        command.add_argument("--output", type=Path, required=True)
    args = parser.parse_args(argv)
    observer = _observer()
    try:
        if args.output.exists():
            raise observer.ReleaseEvidenceError("output_already_exists")
        if args.command == "fixture-probe":
            digest = observer.write_native_storage_probe(args.output)
            print(f"native-storage-probe SHA256: {digest}")
            return 0
        if args.command == "identity":
            result = observer.installed_runtime_identity(args.wheel, args.source_root)
        elif args.command == "receipt":
            # Load the observer checkout's schema, never Python supplied by a plan
            # or candidate source root. Assembly verifies its exact module bytes.
            sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
            result = observer.assemble_release_receipt(
                wheel=args.wheel, source_root=args.source_root, plan_path=args.plan,
                identity_path=args.identity, rollback_path=args.rollback,
            )
        else:
            result = observer.rehearse_rollback(
                candidate_wheel=args.candidate_wheel, prior_wheel=args.prior_wheel,
                candidate_sha256=args.candidate_sha256, prior_sha256=args.prior_sha256,
                probe_script=args.probe_script, probe_sha256=args.probe_sha256,
                workspace=args.workspace, wheelhouse=args.wheelhouse, timeout=args.timeout,
            )
        observer.write_receipt(args.output, result)
    except (observer.ReleaseEvidenceError, OSError, ValueError, KeyError) as exc:
        code = str(exc) if isinstance(exc, observer.ReleaseEvidenceError) else "release_observation_failed"
        parser.exit(2, f"release evidence error: {code}\n")
    print(f"{result['schema']}: {result['status']}")
    return 0 if result["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
