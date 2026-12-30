"""The processes of the package look for reference cycles less often; a library user's do not."""

from __future__ import annotations

import gc
import json
import subprocess
import sys
from collections.abc import Iterator

import pytest

from bundleInspector.utils.process_tuning import tune_garbage_collection


@pytest.fixture(autouse=True)
def _restore() -> Iterator[None]:
    enabled, thresholds = gc.isenabled(), gc.get_threshold()
    yield
    gc.set_threshold(*thresholds)
    (gc.enable if enabled else gc.disable)()


def test_the_young_threshold_is_only_raised() -> None:
    gc.enable()
    gc.set_threshold(700, 10, 10)
    older = gc.get_threshold()[1:]
    tune_garbage_collection()
    assert gc.get_threshold() == (100_000, *older)
    gc.set_threshold(250_000, 7)
    chosen = gc.get_threshold()
    tune_garbage_collection()
    assert gc.get_threshold() == chosen


def test_a_collector_that_is_off_stays_as_it_is() -> None:
    gc.set_threshold(0)
    tune_garbage_collection()
    assert gc.get_threshold()[0] == 0
    gc.set_threshold(700, 10, 10)
    gc.disable()
    tune_garbage_collection()
    assert gc.get_threshold()[0] == 700 and not gc.isenabled()


def test_commands_and_workers_are_tuned_and_imports_are_not() -> None:
    def threshold(code: str) -> int:
        run = subprocess.run(
            [sys.executable, "-c", f"import gc, json\n{code}\nprint(); print(json.dumps(gc.get_threshold()[0]))"],
            capture_output=True, text=True, timeout=60, check=True,
        )
        return int(json.loads(run.stdout.splitlines()[-1]))

    default = threshold("pass")
    assert threshold("import bundleInspector.core.asset_analysis, bundleInspector.cli") == default
    assert threshold(
        "from bundleInspector.entrypoint import main\n"
        "try: main(['--version'])\nexcept SystemExit: pass"
    ) == 100_000
    assert threshold(
        "from bundleInspector.config import Config\n"
        "from bundleInspector.core.asset_analysis import init_worker\ninit_worker(Config())"
    ) == 100_000
