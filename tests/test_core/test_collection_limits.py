"""Lifting a collection limit must not lift a memory or safety bound.

`crawler.max_js_files` carried five jobs at once: it capped assets admitted by the headless
collector, sized the captured-response-body queue, bounded `_FrontierSelection`'s memory, served as
the dependency-expansion runaway guard, and truncated the global download set. Only the first and
the last are work limits. This module pins that the other three survive the cap being lifted, and
that every configuration expressible before the split keeps its exact former behaviour.
"""

from __future__ import annotations

import pytest

from bundleInspector.collector.headless import (
    _CAPTURED_BODY_QUEUE_DEPTH,
    _captured_body_queue_depth,
)
from bundleInspector.config import Config, CrawlerConfig
from bundleInspector.core.orchestrator import _FRONTIER_MAX_ROUNDS, _FRONTIER_ROUND_URLS


def test_the_numeric_defaults_are_unchanged() -> None:
    crawler = CrawlerConfig()
    assert (crawler.max_pages, crawler.max_js_files, crawler.max_route_exploration) == (
        100,
        1000,
        20,
    )


@pytest.mark.parametrize(
    ("cap", "below", "at"),
    [(100, 99, 100), (1, 0, 1), (0, -1, 0)],
)
def test_a_numeric_cap_admits_strictly_below_itself(cap: int, below: int, at: int) -> None:
    # The helpers replaced `count >= cap` comparisons, so the boundary must not move by one.
    crawler = CrawlerConfig(max_pages=cap, max_js_files=cap, max_route_exploration=cap)
    assert crawler.admits_page(below) is (below < cap)
    assert crawler.admits_page(at) is False
    assert crawler.admits_asset(at) is False
    assert crawler.admits_route(at) is False


def test_zero_still_means_off_and_is_not_read_as_unlimited() -> None:
    # `max_route_exploration <= 0` meant "exploration disabled" and `max_pages = 0` meant "stop at
    # once". Reusing 0 for "no limit" would have inverted both.
    assert CrawlerConfig(max_route_exploration=0).admits_route(0) is False
    assert CrawlerConfig(max_pages=0).admits_page(0) is False
    assert CrawlerConfig(max_route_exploration=0).clamp_route_count(7) == 0


def test_a_lifted_cap_admits_any_count() -> None:
    crawler = CrawlerConfig(max_pages=None, max_js_files=None, max_route_exploration=None)
    assert crawler.admits_page(10**9)
    assert crawler.admits_asset(10**9)
    assert crawler.admits_route(10**9)
    # A resumed count is passed through rather than clamped to a budget that no longer exists.
    assert crawler.clamp_route_count(7) == 7
    assert crawler.clamp_route_count(-3) == 0


@pytest.mark.parametrize("cap", [1, 50, 1000, 4096, None])
def test_the_body_queue_stays_bounded_and_matches_the_old_depth(cap: int | None) -> None:
    depth = _captured_body_queue_depth(CrawlerConfig(max_js_files=cap))
    assert 1 <= depth <= _CAPTURED_BODY_QUEUE_DEPTH
    if cap is not None:
        # The queue used to be `max(1, max_js_files)`; reproduce it for every expressible cap.
        assert depth == max(1, min(cap, _CAPTURED_BODY_QUEUE_DEPTH))
    else:
        assert depth == _CAPTURED_BODY_QUEUE_DEPTH


def test_the_frontier_bounds_equal_the_caps_former_default() -> None:
    # A scan that does not lift the cap must behave exactly as before, which is only true while
    # these equal the default `max_js_files` they replaced.
    assert _FRONTIER_ROUND_URLS == _FRONTIER_MAX_ROUNDS == 1000
    assert CrawlerConfig().max_js_files == _FRONTIER_ROUND_URLS


def test_the_per_asset_byte_bound_is_not_lifted_with_the_counts() -> None:
    # One response body is read into memory whole, so this bound has no backpressure story and is
    # deliberately left as a number an operator raises explicitly.
    crawler = CrawlerConfig(max_pages=None, max_js_files=None, max_route_exploration=None)
    assert crawler.max_file_size == 10 * 1024 * 1024
    with pytest.raises(ValueError, match="max_file_size must be <="):
        CrawlerConfig(max_file_size=65 * 1024 * 1024)


def test_lifting_the_caps_leaves_the_serialized_key_set_untouched() -> None:
    """The resolved key set is a pinned contract (resume identity, release evidence)."""
    default = Config().to_dict()["crawler"]
    lifted_config = Config()
    lifted_config.crawler = CrawlerConfig(
        max_pages=None, max_js_files=None, max_route_exploration=None
    )
    lifted = lifted_config.to_dict()["crawler"]

    assert set(default) == set(lifted)
    assert default["max_pages"] == 100
    assert lifted["max_pages"] is None
    assert lifted["max_js_files"] is None
    assert lifted["max_route_exploration"] is None
