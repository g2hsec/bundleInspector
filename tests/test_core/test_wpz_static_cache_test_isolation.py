"""WP-Z Z-4: the static facts cache tests do not depend on which tests ran before them.

A deep copy of an IR carrying the authenticated reparse projection makes `copyreg` memoize
`__slotnames__` on the slotted producer class for the rest of the process; the static cache then
bypasses itself (its producer contract check sees a changed class), and two static-cache tests
failed whenever such a test ran earlier in the same process.
"""

from __future__ import annotations

import copy
import copyreg
import os
import subprocess
import sys
from pathlib import Path

from bundleInspector.core import static_cache_runtime
from bundleInspector.rules.detectors import public_config
from tests.test_core.test_static_facts_cache import _copyreg_slot_names

_ROOT = Path(__file__).resolve().parents[2]


def _contract_classes() -> list[type]:
    return [model for _ns, _bindings, classes in static_cache_runtime._CONTRACTS for model, *_ in classes]


def test_slot_name_memo_of_a_slotted_producer_class_disables_the_static_cache(monkeypatch) -> None:
    projection = public_config._AuthenticatedReparseProjection
    monkeypatch.setattr(projection, "__slotnames__", None, raising=False)
    monkeypatch.delattr(projection, "__slotnames__")
    assert static_cache_runtime._known_producer()

    copy.copy(object.__new__(projection))

    assert vars(projection)["__slotnames__"] == list(projection.__slots__)
    assert not static_cache_runtime._known_producer()


def test_slot_name_helper_matches_copyreg_for_every_producer_class(monkeypatch) -> None:
    classes = _contract_classes()
    assert public_config._AuthenticatedReparseProjection in classes
    for model in classes:
        monkeypatch.setattr(model, "__slotnames__", None, raising=False)
        monkeypatch.delattr(model, "__slotnames__")
        assert copyreg._slotnames(model) == _copyreg_slot_names(model), model


def test_static_facts_cache_tests_pass_after_the_projection_deep_copy_test(tmp_path: Path) -> None:
    env = {**os.environ, "PYTHONPATH": os.pathsep.join(filter(None, (
        str(Path(public_config.__file__).resolve().parents[3]),
        os.environ.get("PYTHONPATH", ""),
    )))}
    env.pop("BUNDLEINSPECTOR_NATIVE_PARSER", None)
    completed = subprocess.run(
        [
            sys.executable,
            "-m",
            "pytest",
            "-q",
            "-p",
            "no:cacheprovider",
            "-o",
            "addopts=",
            "-p",
            "no:randomly",
            f"--basetemp={tmp_path / 'run'}",
            "tests/test_detection_quality/test_route_authenticated_recovery_projection.py"
            "::test_projection_sidecar_is_distinct_opaque_and_model_serialization_neutral",
            "tests/test_core/test_static_facts_cache.py",
        ],
        cwd=_ROOT,
        env=env,
        capture_output=True,
        text=True,
        timeout=600,
        check=False,
    )

    assert completed.returncode == 0, completed.stdout[-4000:] + completed.stderr[-2000:]
    assert "16 passed" in completed.stdout

