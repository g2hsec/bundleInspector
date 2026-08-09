"""Direct contract tests for URL and content deduplication."""

from __future__ import annotations

import pytest

from bundleInspector.core.dedup import DedupCache


@pytest.mark.parametrize(
    ("left", "right", "expected"),
    [
        (
            "HTTP://EXAMPLE.COM:80/assets/app.js",
            "http://example.com/assets/app.js",
            "http://example.com/assets/app.js",
        ),
        (
            "HTTPS://EXAMPLE.COM:443/assets/app.js#first",
            "https://example.com/assets/app.js#second",
            "https://example.com/assets/app.js",
        ),
        (
            "https://example.com/assets/app.js///",
            "https://example.com/assets/app.js",
            "https://example.com/assets/app.js",
        ),
        (
            "https://example.com/",
            "https://example.com",
            "https://example.com",
        ),
    ],
)
def test_canonical_url_identity_preserves_existing_alias_policy(
    left: str,
    right: str,
    expected: str,
) -> None:
    assert DedupCache.canonical_url_identity(left) == expected
    assert DedupCache.canonical_url_identity(right) == expected

    for first, second in ((left, right), (right, left)):
        cache = DedupCache()
        assert cache.add_url(first)
        assert cache.has_url(second)
        assert not cache.add_url(second)
        assert cache.url_count == 1


@pytest.mark.parametrize(
    ("left", "right"),
    [
        (
            "https://example.com:444/assets/app.js",
            "https://example.com/assets/app.js",
        ),
        (
            "https://example.com/assets/app.js?mode=one",
            "https://example.com/assets/app.js?mode=two",
        ),
        (
            "https://example.com/assets/App.js",
            "https://example.com/assets/app.js",
        ),
    ],
)
def test_canonical_url_identity_keeps_existing_distinct_resources(
    left: str,
    right: str,
) -> None:
    assert DedupCache.canonical_url_identity(
        left
    ) != DedupCache.canonical_url_identity(right)

    cache = DedupCache()
    assert cache.add_url(left)
    assert cache.add_url(right)
    assert cache.url_count == 2


@pytest.mark.parametrize(
    ("url", "expected"),
    [
        (
            "HTTPS://User:Pass@EXAMPLE.COM:443/a.js?x=%2F#first",
            "https://User:Pass@example.com/a.js?x=%2F",
        ),
        (
            "HTTP://User@[2001:DB8::1]:80/a.js#fragment",
            "http://User@[2001:db8::1]/a.js",
        ),
        (
            "https://EXAMPLE.COM:444/a%2f.js/?x=%2f",
            "https://example.com:444/a%2f.js/?x=%2f",
        ),
        ("https://EXAMPLE.COM", "https://example.com/"),
        ("https://example.com/", "https://example.com/"),
    ],
)
def test_resource_url_identity_normalizes_only_request_equivalent_parts(
    url: str,
    expected: str,
) -> None:
    assert DedupCache.resource_url_identity(url) == expected


@pytest.mark.parametrize(
    ("left", "right"),
    [
        ("https://example.com/a.js", "https://example.com/a.js/"),
        ("https://example.com/a.js?x=1", "https://example.com/a.js?x=2"),
        ("https://example.com/a.js", "https://example.com:444/a.js"),
        ("https://example.com/A.js", "https://example.com/a.js"),
        (
            "https://User@example.com/a.js",
            "https://user@example.com/a.js",
        ),
        ("https://example.com/a%2F.js", "https://example.com/a%2f.js"),
    ],
)
def test_resource_url_identity_preserves_distinct_request_resources(
    left: str,
    right: str,
) -> None:
    assert DedupCache.resource_url_identity(left) != DedupCache.resource_url_identity(
        right
    )
