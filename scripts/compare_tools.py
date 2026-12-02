"""Validate an offline comparison manifest; no tools, network, or benchmarks are run."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
SRC_ROOT = REPO_ROOT / "src"
if str(SRC_ROOT) not in sys.path:
    sys.path.insert(0, str(SRC_ROOT))

from bundleInspector.validation.tool_comparison import (  # noqa: E402
    ToolComparisonManifestV1,
    comparison_preflight,
    load_comparison_manifest,
)
from bundleInspector.validation.tool_comparison_attestation import (  # noqa: E402
    load_comparison_trust_document,
)
from bundleInspector.validation.tool_comparison_evidence import (  # noqa: E402
    ComparisonEvidenceV1,
    comparison_artifact_schemas,
    load_comparison_evidence,
    validate_comparison_evidence,
)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--manifest", type=Path, help="Read one bounded JSON declaration manifest")
    source.add_argument("--schema", action="store_true", help="Print the manifest JSON Schema")
    source.add_argument("--evidence-schema", action="store_true", help="Print the evidence-pack JSON Schema")
    source.add_argument("--artifact-schemas", action="store_true", help="Print schemas of referenced JSON artifacts")
    parser.add_argument("--evidence", type=Path, help="Check an offline attempt ledger with --manifest")
    parser.add_argument("--artifacts", type=Path, help="Local directory of <sha256>.artifact files")
    parser.add_argument("--trust-policy", type=Path, help="Operator-selected witness keys for this exact manifest")
    parser.add_argument("--attestations", type=Path, help="Signed execution and independent label-review statements")
    args = parser.parse_args(argv)
    if bool(args.evidence) != bool(args.artifacts) or (args.evidence and args.manifest is None):
        parser.error("--evidence and --artifacts require each other and --manifest")
    if bool(args.trust_policy) != bool(args.attestations) or (args.trust_policy and not args.evidence):
        parser.error("--trust-policy and --attestations require each other and --evidence")
    try:
        if args.schema:
            payload = ToolComparisonManifestV1.model_json_schema()
        elif args.evidence_schema:
            payload = ComparisonEvidenceV1.model_json_schema()
        elif args.artifact_schemas:
            payload = comparison_artifact_schemas()
        else:
            manifest = load_comparison_manifest(args.manifest)
            payload = (
                validate_comparison_evidence(
                    manifest, load_comparison_evidence(args.evidence), args.artifacts,
                    trust_policy=(load_comparison_trust_document(args.trust_policy, policy=True)
                                  if args.trust_policy else None),
                    attestations=(load_comparison_trust_document(args.attestations)
                                  if args.attestations else None),
                ) if args.evidence else comparison_preflight(manifest)
            )
    except (OSError, ValueError, TypeError, RecursionError):
        # Validation exceptions can include supplied values; keep source/credential text out of logs.
        parser.exit(2, "comparison validation rejected the supplied artifacts\n")
    print(json.dumps(payload, indent=2, sort_keys=True, allow_nan=False))
    # Exit zero means evidence was inspected, never a comparison or release pass.
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
