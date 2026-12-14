"""The command line is how an operator lifts a collection limit.

Before this, `max_pages`, `max_js_files`, `max_route_exploration` and `max_file_size` were
configuration-file only: `cli.py` applied just `--depth` and `--rate-limit` to the crawler, so a
scan that needed to collect past the defaults had no way to ask. These tests pin the new options and
the one rule that is easy to get backwards -- an explicit count beats the blanket lift.
"""

from __future__ import annotations

from click import Command, Context
from click.core import ParameterSource

from bundleInspector.cli import _build_config, _limit_label
from bundleInspector.config import Config


def _context(*supplied: str) -> Context:
    context = Context(Command("limit-test"))
    for name in supplied:
        context.set_parameter_source(name, ParameterSource.COMMANDLINE)
    return context


def _config(**limits: object) -> Config:
    return _build_config(
        ctx=_context(),
        urls=["https://app.example"],
        scope_domains=[],
        cookies=[],
        headers=[],
        depth=3,
        rate_limit=1.0,
        headless=False,
        output_format="json",
        output_file=None,
        verbose=False,
        debug=False,
        quiet=True,
        **limits,  # type: ignore[arg-type]
    )


def test_no_option_leaves_every_default_in_place() -> None:
    crawler = _config().crawler
    assert (crawler.max_pages, crawler.max_js_files, crawler.max_route_exploration) == (
        100,
        1000,
        20,
    )
    assert crawler.max_file_size == 10 * 1024 * 1024


def test_the_blanket_flag_lifts_the_three_counts_and_nothing_else() -> None:
    crawler = _config(no_collection_limits=True).crawler
    assert crawler.max_pages is None
    assert crawler.max_js_files is None
    assert crawler.max_route_exploration is None
    # The per-asset byte bound is not a count and is not lifted with them.
    assert crawler.max_file_size == 10 * 1024 * 1024


def test_an_explicit_count_beats_the_blanket_lift() -> None:
    crawler = _config(no_collection_limits=True, max_pages=500).crawler
    assert crawler.max_pages == 500
    # Everything the operator did not pin is still lifted.
    assert crawler.max_js_files is None
    assert crawler.max_route_exploration is None


def test_each_count_can_be_set_on_its_own() -> None:
    crawler = _config(max_pages=7, max_js_files=11, max_routes=0).crawler
    assert (crawler.max_pages, crawler.max_js_files, crawler.max_route_exploration) == (7, 11, 0)
    # Passing 0 for routes still disables exploration rather than lifting it.
    assert crawler.admits_route(0) is False


def test_the_asset_size_option_is_given_in_mebibytes() -> None:
    assert _config(max_asset_size=32).crawler.max_file_size == 32 * 1024 * 1024


def test_the_run_summary_names_a_lifted_bound() -> None:
    # `str(None)` would print "None" in the operator's run summary, which reads like a bug.
    assert _limit_label(None) == "unlimited"
    assert _limit_label(100) == "100"
    assert _limit_label(0) == "0"
