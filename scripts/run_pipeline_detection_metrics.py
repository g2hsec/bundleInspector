"""Run the bounded local/remote operational detection corpus gate."""

from __future__ import annotations

import argparse
import contextlib
import importlib
import json
import sys
import tempfile
from collections.abc import Callable
from pathlib import Path
from typing import Protocol, cast


class _PipelineValidationResult(Protocol):
    passed: bool

    def to_dict(self) -> dict[str, object]: ...

REPO_ROOT = Path(__file__).resolve().parents[1]
SRC_ROOT = REPO_ROOT / "src"
if str(SRC_ROOT) not in sys.path:
    sys.path.insert(0, str(SRC_ROOT))

_pipeline_metrics = importlib.import_module(
    "bundleInspector.validation.pipeline_metrics"
)
PipelineCorpusError = cast(
    type[Exception],
    _pipeline_metrics.PipelineCorpusError,
)
run_pipeline_corpus_sync = cast(
    Callable[[Path, Path], _PipelineValidationResult],
    _pipeline_metrics.run_pipeline_corpus_sync,
)


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--corpus",
        type=Path,
        default=REPO_ROOT / "tests" / "corpus",
        help="Frozen public corpus root",
    )
    parser.add_argument(
        "--work-dir",
        type=Path,
        default=None,
        help="Optional parent for ephemeral scanner persistence; defaults to an OS temp directory",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=None,
        help="Optional JSON result path",
    )
    return parser


def _render(payload: dict[str, object]) -> str:
    return json.dumps(
        payload,
        indent=2,
        sort_keys=True,
        ensure_ascii=True,
        allow_nan=False,
    )


def _emit(payload: dict[str, object], output: Path | None) -> None:
    rendered = _render(payload)
    if output is not None:
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(rendered + "\n", encoding="utf-8")
    print(rendered)


def _error_payload(error_type: str, exc: BaseException) -> dict[str, object]:
    return {
        "passed": False,
        "error": "operational pipeline certification could not complete",
        "error_type": error_type,
        "exception_type": type(exc).__name__,
    }


def _emit_with_output_fallback(
    payload: dict[str, object],
    output: Path | None,
) -> bool:
    try:
        _emit(payload, output)
    except (OSError, TypeError, ValueError) as exc:
        _emit(_error_payload("output_error", exc), None)
        return False
    return True


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        # Scanner diagnostics remain useful on stderr, while stdout stays one complete JSON
        # document for CI and release tooling.
        with contextlib.redirect_stdout(sys.stderr):
            if args.work_dir is None:
                with tempfile.TemporaryDirectory(
                    prefix="bundleinspector-pipeline-gate-"
                ) as temporary:
                    result = run_pipeline_corpus_sync(args.corpus, Path(temporary))
            else:
                args.work_dir.mkdir(parents=True, exist_ok=True)
                result = run_pipeline_corpus_sync(args.corpus, args.work_dir)
    except PipelineCorpusError as exc:
        _emit_with_output_fallback(
            _error_payload("pipeline_corpus_error", exc),
            args.output,
        )
        return 2
    except Exception as exc:
        _emit_with_output_fallback(
            _error_payload("operational_error", exc),
            args.output,
        )
        return 2
    payload = result.to_dict()
    if not _emit_with_output_fallback(payload, args.output):
        return 2
    return 0 if result.passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
