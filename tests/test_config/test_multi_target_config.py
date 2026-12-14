"""Configuration contracts of a multi-target scan (F01 §8.2 and §8.3).

``scope.add_seed_domain`` refuses to grow ``allowed_domains`` past what ``ScopePolicy`` compiles
(G4), and ``crawler.excluded_page_hosts`` -- the other targets' page hosts, set by the run itself --
is sparse, normalized, and not a user configuration option.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from bs4 import BeautifulSoup
from pydantic import ValidationError

from bundleInspector.collector.headless import HeadlessMultiPageCollector
from bundleInspector.collector.scope import ScopePolicy
from bundleInspector.collector.static import MultiPageStaticCollector
from bundleInspector.config import MAX_SCOPE_PATTERNS, Config, CrawlerConfig, ScopeConfig
from bundleInspector.core.url_utils import page_host_key


def test_a_seed_that_would_overflow_the_scope_is_refused_whole() -> None:
    scope = ScopeConfig()
    for index in range(MAX_SCOPE_PATTERNS // 2):
        scope.add_seed_domain(f"https://site{index}.example/")
    assert len(scope.allowed_domains) == MAX_SCOPE_PATTERNS
    before = list(scope.allowed_domains)
    with pytest.raises(ValueError, match="separate targets"):
        scope.add_seed_domain("https://one-more.example/")
    assert scope.allowed_domains == before
    # A seed whose patterns are already present adds nothing and still fits.
    scope.add_seed_domain("https://site0.example/other")
    assert scope.allowed_domains == before
    assert ScopePolicy.MAX_PATTERNS == MAX_SCOPE_PATTERNS


def test_a_seed_with_a_port_adds_its_netloc_once() -> None:
    scope = ScopeConfig()
    scope.add_seed_domain("http://127.0.0.1:18781/")
    scope.add_seed_domain("http://127.0.0.1:18781/admin")
    assert scope.allowed_domains == ["*.127.0.0.1", "127.0.0.1", "127.0.0.1:18781"]


@pytest.mark.parametrize(
    ("url", "key"),
    [
        ("https://A.Example:443/x", "a.example"),
        ("http://a.example:80/", "a.example"),
        ("http://127.0.0.1:18781/", "127.0.0.1:18781"),
        ("https://[::1]:8443/", "[::1]:8443"),
        ("https://bücher.example/", "xn--bcher-kva.example"),
        ("ftp://a.example/", None),
        ("not a url", None),
        ("http://a.example:99999/", None),
    ],
)
def test_page_host_key(url: str, key: str | None) -> None:
    assert page_host_key(url) == key


def test_excluded_page_hosts_are_normalized_and_sparse() -> None:
    crawler = CrawlerConfig(excluded_page_hosts=["B.example", "a.example:8080", "b.example"])
    assert crawler.excluded_page_hosts == ["a.example:8080", "b.example"]
    assert crawler.page_host_excluded("https://b.example/login")
    assert crawler.page_host_excluded("http://a.example:8080/")
    assert not crawler.page_host_excluded("http://a.example/")
    assert not CrawlerConfig().page_host_excluded("https://b.example/")
    assert "excluded_page_hosts" not in Config().to_report_dict()["crawler"]
    config = Config()
    config.crawler.excluded_page_hosts = ["b.example"]
    assert config.to_report_dict()["crawler"]["excluded_page_hosts"] == ["b.example"]


@pytest.mark.parametrize("value", ["https://b.example/", "b.example/path", "", ".example", "a b"])
def test_excluded_page_hosts_reject_anything_but_host_and_port(value: str) -> None:
    with pytest.raises(ValidationError, match=r"host\[:port\]"):
        CrawlerConfig(excluded_page_hosts=[value])


def test_a_configuration_file_cannot_set_excluded_page_hosts(tmp_path: Path) -> None:
    path = tmp_path / "config.json"
    path.write_text(json.dumps({"crawler": {"excluded_page_hosts": ["b.example"]}}), encoding="utf-8")
    with pytest.raises(ValueError, match="crawler.excluded_page_hosts"):
        Config.from_file(path)


def _scope() -> ScopePolicy:
    return ScopePolicy(ScopeConfig(allowed_domains=["127.0.0.1"]))


def test_static_link_following_skips_the_other_targets_pages() -> None:
    crawler = MultiPageStaticCollector(CrawlerConfig(excluded_page_hosts=["127.0.0.1:2"]))
    soup = BeautifulSoup(
        '<a href="/admin">own</a><a href="http://127.0.0.1:2/beta">other target</a>'
        '<a href="http://127.0.0.1:3/cdn">in scope, no target</a>',
        "html.parser",
    )
    assert crawler._extract_page_links(soup, "http://127.0.0.1:1/", _scope()) == [
        "http://127.0.0.1:1/admin", "http://127.0.0.1:3/cdn",
    ]


def test_headless_link_following_skips_the_other_targets_pages() -> None:
    crawler = HeadlessMultiPageCollector(
        CrawlerConfig(use_headless=True, excluded_page_hosts=["127.0.0.1:2"]),
    )
    links = ["http://127.0.0.1:2/a", "http://127.0.0.1:2/b"]
    assert crawler._filter_page_links(links, "http://127.0.0.1:2/", _scope()) == []
    allowed = HeadlessMultiPageCollector(CrawlerConfig(use_headless=True))
    assert allowed._filter_page_links(links, "http://127.0.0.1:2/", _scope()) == links
