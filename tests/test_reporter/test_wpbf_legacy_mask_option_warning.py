"""WP-BF D2: a reporter constructed directly with a legacy masking option says that it ignores it.

OUT-01 already warns when the option comes from the configuration (report + console). A library
caller that passes ``mask_secrets`` or ``secret_visible_chars`` to a reporter gets the same text as a
``LegacyMaskingOptionWarning``; the reporter's output and attributes stay exactly as without the
option (original values are always kept).
"""

from __future__ import annotations

import importlib
import inspect
import pkgutil
import warnings

import pytest

import bundleInspector.reporter as reporter_package
from bundleInspector.core.report_finalizer import (
    LEGACY_MASKING_WARNING_PREFIX,
    LegacyMaskingOptionWarning,
    legacy_masking_warning,
    reporter_legacy_masking_options,
)
from bundleInspector.reporter.base import BaseReporter
from bundleInspector.reporter.dashboard_reporter import DashboardReporter
from bundleInspector.reporter.json_reporter import JSONReporter
from bundleInspector.reporter.sarif_reporter import SARIFReporter
from bundleInspector.storage.models import (
    Category,
    Confidence,
    Evidence,
    Finding,
    Report,
    Severity,
)

_REPORTERS = (JSONReporter, DashboardReporter, SARIFReporter)
_SECRET = "wpbf-legacy-option-canary-5Kq9"


def _report() -> Report:
    return Report(
        id="wpbf-legacy-option-report",
        job_id="wpbf-legacy-option-job",
        findings=[Finding(
            id="wpbf-finding", rule_id="secret-detector", category=Category.SECRET,
            severity=Severity.HIGH, confidence=Confidence.HIGH, title="Token",
            evidence=Evidence(
                file_url="https://example.test/app.js", file_hash="h", line=1,
                snippet=f'const token = "{_SECRET}";',
            ),
            extracted_value=_SECRET,
        )],
    )


def _legacy_warnings(caught: list[warnings.WarningMessage]) -> list[warnings.WarningMessage]:
    return [item for item in caught if issubclass(item.category, LegacyMaskingOptionWarning)]


def _construct(reporter_type: type[BaseReporter], **options: object) -> tuple[
    BaseReporter, list[warnings.WarningMessage],
]:
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        reporter = reporter_type(**options)
    return reporter, _legacy_warnings(caught)


@pytest.mark.parametrize("reporter_type", _REPORTERS)
@pytest.mark.parametrize("options", [
    {},
    {"mask_secrets": False},
    {"secret_visible_chars": 4},
    {"mask_secrets": False, "secret_visible_chars": 4},
    {"mask_secrets": None},
])
def test_default_options_construct_without_a_warning(reporter_type, options):
    _reporter, caught = _construct(reporter_type, **options)

    assert caught == []


@pytest.mark.parametrize("reporter_type", _REPORTERS)
@pytest.mark.parametrize(("options", "arguments"), [
    ({"mask_secrets": True}, "mask_secrets=True"),
    ({"secret_visible_chars": 2}, "secret_visible_chars=2"),
    ({"secret_visible_chars": 0}, "secret_visible_chars=0"),
    ({"mask_secrets": True, "secret_visible_chars": 8}, "mask_secrets=True, secret_visible_chars=8"),
])
def test_legacy_options_warn_once_with_the_out01_text(reporter_type, options, arguments):
    _reporter, caught = _construct(reporter_type, **options)

    expected = legacy_masking_warning((f"{reporter_type.__name__}({arguments})",))
    assert [str(item.message) for item in caught] == [expected]
    assert expected.startswith(LEGACY_MASKING_WARNING_PREFIX)
    assert expected.endswith(
        "reports contain original values; do not upload SARIF/JSON/HTML to shared systems "
        "without review"
    )
    # The warning points at the caller that passed the option, not at the reporter module.
    assert caught[0].filename == __file__


@pytest.mark.parametrize("reporter_type", _REPORTERS)
def test_ignored_option_changes_neither_output_nor_attributes(reporter_type):
    report = _report()
    legacy, caught = _construct(reporter_type, mask_secrets=True)
    default, none = _construct(reporter_type)

    assert len(caught) == 1 and none == []
    # Same attribute set and values: native output paths keep selecting the same reporters.
    assert vars(legacy) == vars(default)
    assert legacy.mask_secrets is False
    rendered = legacy.generate(report)
    assert rendered == default.generate(report)
    assert _SECRET in rendered


@pytest.mark.parametrize("reporter_type", _REPORTERS)
def test_non_default_visible_chars_keeps_the_value_but_not_a_mask(reporter_type):
    report = _report()
    legacy, caught = _construct(reporter_type, secret_visible_chars=0)
    default, _none = _construct(reporter_type)

    assert len(caught) == 1
    assert legacy.secret_visible_chars == 0
    assert {key: value for key, value in vars(legacy).items() if key != "secret_visible_chars"} == {
        key: value for key, value in vars(default).items() if key != "secret_visible_chars"
    }
    assert _SECRET in legacy.generate(report)


def test_subclass_warning_names_the_constructed_class():
    class CustomJSONReporter(JSONReporter):
        pass

    _reporter, caught = _construct(CustomJSONReporter, mask_secrets=True)

    assert [str(item.message) for item in caught] == [
        legacy_masking_warning(("CustomJSONReporter(mask_secrets=True)",)),
    ]


def test_warning_category_can_be_turned_into_an_error():
    with warnings.catch_warnings():
        warnings.simplefilter("error", LegacyMaskingOptionWarning)
        with pytest.raises(LegacyMaskingOptionWarning):
            JSONReporter(mask_secrets=True)


@pytest.mark.parametrize(("mask_secrets", "visible_chars", "expected"), [
    (False, 4, ()),
    (None, 4, ()),
    (0, 4, ()),
    (True, 4, ("R(mask_secrets=True)",)),
    (1, 4, ("R(mask_secrets=1)",)),
    (False, 3, ("R(secret_visible_chars=3)",)),
    (False, "4", ("R(secret_visible_chars='4')",)),
    (False, 4.0, ("R(secret_visible_chars=4.0)",)),
    (False, True, ("R(secret_visible_chars=True)",)),
    (True, 0, ("R(mask_secrets=True, secret_visible_chars=0)",)),
])
def test_reporter_legacy_option_detection(mask_secrets, visible_chars, expected):
    assert reporter_legacy_masking_options("R", mask_secrets, visible_chars) == expected


def test_every_reporter_accepting_a_legacy_option_is_covered():
    for module in pkgutil.iter_modules(reporter_package.__path__, f"{reporter_package.__name__}."):
        importlib.import_module(module.name)
    pending = list(BaseReporter.__subclasses__())
    accepting = set()
    while pending:
        cls = pending.pop()
        pending.extend(cls.__subclasses__())
        if not cls.__module__.startswith(f"{reporter_package.__name__}."):
            continue
        parameters = inspect.signature(cls.__init__).parameters
        if "mask_secrets" in parameters or "secret_visible_chars" in parameters:
            accepting.add(cls)

    assert accepting == set(_REPORTERS)
