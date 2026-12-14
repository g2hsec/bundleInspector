"""Every lane that sends a credential resolves it for the origin it is talking to.

`AuthConfig.per_origin` lets one run collect several authenticated sites without a session crossing
between them. The request path honoured it, but both crawl lanes read the flat `auth.*` fields,
which a per-origin configuration leaves empty -- so an authenticated multi-site scan crawled every
page unauthenticated in those lanes while the asset downloads were authenticated.

These tests pin the resolution for the static lane and the three-way agreement between the lanes.
The headless lane's own browser-context assertions live in `test_headless.py`, beside the fake
browser they need.
"""

from __future__ import annotations

import pytest

from bundleInspector.collector.static import MultiPageStaticCollector, StaticCollector
from bundleInspector.config import AuthConfig, CrawlerConfig, CredentialSet, origin_key

_A = ("https", "app.example", 443)
_B = ("https", "portal.other", 443)
_PER_ORIGIN = AuthConfig(
    per_origin={
        origin_key(_A): CredentialSet(cookies={"sessA": "AAA"}),
        origin_key(_B): CredentialSet(cookies={"sessB": "BBB"}),
    }
)


def _cookie_header(auth: AuthConfig, *, visiting: str, requesting: str | None = None,
                   flat_origins: frozenset[tuple[str, str, int]] | None = None) -> str | None:
    collector = StaticCollector(CrawlerConfig(), auth, flat_credential_origins=flat_origins)
    collector._bind_auth_origin(f"https://{visiting}/")
    headers = collector._request_headers(f"https://{requesting or visiting}/main.js")
    return headers.get("Cookie")


@pytest.mark.parametrize(
    ("host", "expected"),
    [("app.example", "sessA=AAA"), ("portal.other", "sessB=BBB")],
)
def test_the_static_lane_sends_each_site_its_own_session(host: str, expected: str) -> None:
    assert _cookie_header(_PER_ORIGIN, visiting=host) == expected


def test_per_origin_resolution_is_not_a_cross_site_leak() -> None:
    # Resolution picks the credential; `origin_bound_auth_headers` still pins where it may go.
    assert _cookie_header(_PER_ORIGIN, visiting="app.example", requesting="portal.other") is None


def test_an_origin_with_no_entry_receives_nothing() -> None:
    assert _cookie_header(_PER_ORIGIN, visiting="unknown.example") is None


def test_flat_credentials_reach_only_the_origins_they_were_established_for() -> None:
    flat = AuthConfig(cookies={"shared": "S"})
    assert _cookie_header(flat, visiting="app.example", flat_origins=frozenset({_A})) == "shared=S"
    assert _cookie_header(flat, visiting="portal.other", flat_origins=frozenset({_A})) is None


def test_an_unscoped_lane_keeps_the_legacy_behaviour() -> None:
    """`flat_credential_origins=None` must not change a single-site scan."""
    flat = AuthConfig(cookies={"shared": "S"})
    for host in ("app.example", "portal.other"):
        assert _cookie_header(flat, visiting=host) == "shared=S"


def test_the_multi_page_wrapper_forwards_the_scope_to_its_inner_collector() -> None:
    # The wrapper is what the orchestrator builds when `max_depth > 0`, so a scope it dropped
    # would silently restore the un-scoped behaviour for every recursive scan.
    scope = frozenset({_A})
    wrapper = MultiPageStaticCollector(
        CrawlerConfig(), _PER_ORIGIN, flat_credential_origins=scope
    )
    assert wrapper._flat_credential_origins == scope
    assert wrapper._collector._flat_credential_origins == scope


def test_the_three_lanes_agree_on_what_each_origin_gets() -> None:
    """The config helper is the single resolution point; lanes must not re-implement it."""
    for origin, expected in ((_A, {"sessA": "AAA"}), (_B, {"sessB": "BBB"})):
        resolved = _PER_ORIGIN.collector_credentials_for(origin)
        assert resolved is not None and resolved.cookies == expected
        # The request path's own entry point, given the same origin, resolves identically.
        assert _PER_ORIGIN.credentials_for(origin, fallback_origins=frozenset()) is resolved
