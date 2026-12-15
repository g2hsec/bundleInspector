"""A configured `Cookie` header is the request's cookie jar, never a header sent verbatim.

`-H "Cookie: a=1; b=2"` is how a session is copied from a browser or a proxy. Every lane filters a
configured `Cookie` header so that one jar builds the one `Cookie` header a request carries; until
the header's pairs joined that jar, such a scan ran unauthenticated without a word. Explicit
`cookies` (`-c`) win over a header pair of the same name, and a `;` -- the separator -- can never be
part of a cookie: one such value made the browser lane fail as a whole.
"""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from bundleInspector.collector.manifest import ManifestCollector
from bundleInspector.collector.static import StaticCollector
from bundleInspector.config import AuthConfig, CrawlerConfig, CredentialSet, origin_key

_A = ("https", "app.example", 443)
_B = ("https", "portal.other", 443)


def test_the_pairs_of_a_cookie_header_join_the_jar() -> None:
    credentials = CredentialSet(headers={"Cookie": "session=abc123; csrftoken=xyz", "X-Env": "1"})

    assert credentials.request_cookies() == {"session": "abc123", "csrftoken": "xyz"}


def test_explicit_cookies_win_over_a_header_pair_of_the_same_name() -> None:
    credentials = CredentialSet(
        cookies={"session": "from-flag"},
        headers={"cookie": "session=from-header; theme=dark"},
    )

    assert credentials.request_cookies() == {"session": "from-flag", "theme": "dark"}


@pytest.mark.parametrize(
    ("header", "expected"),
    [
        # Any letter case of the header name; blank and nameless pairs carry no cookie.
        ("a=1;;  ; =orphan; b=", {"a": "1", "b": ""}),
        # A value may hold `=`; only the first one separates the name.
        ("token=x=y==", {"token": "x=y=="}),
        # A server reads the first of two pairs that share a name.
        ("sid=first; sid=second", {"sid": "first"}),
        ("flag", {}),
    ],
)
def test_a_cookie_header_is_read_as_a_server_reads_it(header: str, expected: dict[str, str]) -> None:
    assert CredentialSet(headers={"COOKIE": header}).request_cookies() == expected


def test_a_set_without_a_cookie_header_keeps_its_cookies() -> None:
    credentials = CredentialSet(cookies={"session": "s"}, headers={"X-Api-Key": "k"})

    assert credentials.request_cookies() == {"session": "s"}
    assert credentials.request_cookies() is not credentials.cookies


@pytest.mark.parametrize(
    "cookies",
    [{"session": "abc123; csrftoken=xyz"}, {"a;b": "1"}],
)
def test_a_semicolon_in_a_cookie_is_rejected(cookies: dict[str, str]) -> None:
    with pytest.raises(ValidationError, match="give each cookie separately"):
        CredentialSet(cookies=cookies)
    with pytest.raises(ValidationError, match="give each cookie separately"):
        AuthConfig(per_origin={origin_key(_A): {"cookies": cookies}})


def _static_cookie(auth: AuthConfig, host: str) -> str | None:
    collector = StaticCollector(CrawlerConfig(), auth)
    collector._bind_auth_origin(f"https://{host}/")
    headers = collector._request_headers(f"https://{host}/main.js")
    return headers.get("Cookie")


def _manifest_cookie(auth: AuthConfig, host: str) -> str | None:
    collector = ManifestCollector(CrawlerConfig(), auth)
    collector._bind_auth_origin(f"https://{host}/")
    headers = collector._request_headers(f"https://{host}/asset-manifest.json")
    return headers.get("Cookie")


@pytest.mark.parametrize("lane", [_static_cookie, _manifest_cookie])
def test_the_http_lanes_send_the_header_s_cookies_in_their_one_cookie_header(lane) -> None:
    auth = AuthConfig(
        cookies={"session": "from-flag"},
        headers={"Cookie": "session=from-header; csrftoken=xyz", "X-Env": "1"},
    )

    assert lane(auth, "app.example") == "csrftoken=xyz; session=from-flag"


def test_a_per_origin_cookie_header_reaches_only_its_own_origin() -> None:
    auth = AuthConfig(
        per_origin={
            origin_key(_A): CredentialSet(headers={"Cookie": "sessA=AAA"}),
            origin_key(_B): CredentialSet(cookies={"sessB": "BBB"}),
        }
    )

    assert _static_cookie(auth, "app.example") == "sessA=AAA"
    assert _static_cookie(auth, "portal.other") == "sessB=BBB"
    assert auth.collector_credentials_for(_A).request_cookies() == {"sessA": "AAA"}
    assert auth.collector_credentials_for(_B).request_cookies() == {"sessB": "BBB"}
