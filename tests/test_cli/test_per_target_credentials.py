"""Per-target credential attribution for an authenticated multi-site collection.

One session is normally valid for one site, so a run that collects several authenticated sites
has to keep their credentials apart. These tests pin the two halves of that: the CLI decides
which credentials each target origin gets, and the request path then sends nothing else.
"""

from __future__ import annotations

from pathlib import Path

import click
import pytest
from click import Command, Context
from click.core import ParameterSource

from bundleInspector.cli import _build_config, _import_cookies
from bundleInspector.config import Config
from bundleInspector.core.cookie_import import ImportedCookie

TAB = chr(9)
NEWLINE = chr(10)


def _context(*supplied: str) -> Context:
    context = Context(Command("credential-test"))
    for name in supplied:
        context.set_parameter_source(name, ParameterSource.COMMANDLINE)
    return context


def _scan_config(
    urls: list[str],
    *,
    supplied: tuple[str, ...] = (),
    cookies: list[str] | None = None,
    headers: list[str] | None = None,
    bearer_token: str | None = None,
    basic_auth: str | None = None,
    imported: tuple[ImportedCookie, ...] = (),
    share: bool = False,
) -> Config:
    return _build_config(
        ctx=_context(*supplied),
        urls=urls,
        scope_domains=[],
        cookies=cookies or [],
        headers=headers or [],
        depth=3,
        rate_limit=1.0,
        headless=False,
        output_format="json",
        output_file=None,
        verbose=False,
        debug=False,
        quiet=True,
        extra_cookies=imported,
        bearer_token=bearer_token,
        basic_auth=basic_auth,
        share_credentials_across_targets=share,
    )


def _jar(tmp_path: Path) -> Path:
    """A Netscape jar holding one session cookie for each of two sites.

    Both are named ``sid``, which is the ordinary case and the reason a flat ``name -> value``
    mapping cannot describe a multi-site run: one entry simply overwrites the other.
    """
    rows = [
        "# Netscape HTTP Cookie File",
        TAB.join([".a.test", "TRUE", "/", "TRUE", "0", "sid", "A-SESSION"]),
        TAB.join([".b.test", "TRUE", "/", "TRUE", "0", "sid", "B-SESSION"]),
        TAB.join(["c.test", "FALSE", "/", "FALSE", "0", "sid", "C-SESSION"]),
    ]
    path = tmp_path / "jar.txt"
    path.write_text(NEWLINE.join(rows) + NEWLINE, encoding="utf-8")
    return path


def test_each_target_receives_only_the_cookies_its_own_host_recorded(tmp_path) -> None:
    imported = _import_cookies(str(_jar(tmp_path)), None, quiet=True,
                               target_urls=["https://a.test", "https://b.test"])
    config = _scan_config(["https://a.test", "https://b.test"], imported=imported)

    assert config.auth.per_origin["https://a.test"].cookies == {"sid": "A-SESSION"}
    assert config.auth.per_origin["https://b.test"].cookies == {"sid": "B-SESSION"}
    # The jar's third site was never a target, so it is not configured at all.
    assert set(config.auth.per_origin) == {"https://a.test", "https://b.test"}
    # Nothing is left in the run-wide jar for the request path to broadcast.
    assert config.auth.cookies == {}
    assert config.auth.share_across_targets is False


def test_a_single_target_keeps_the_previous_flat_credential_shape(tmp_path) -> None:
    """The unambiguous single-site case must behave exactly as it did before."""
    imported = _import_cookies(str(_jar(tmp_path)), None, quiet=True,
                               target_urls=["https://a.test"])
    config = _scan_config(["https://a.test"], imported=imported)

    assert config.auth.cookies == {"sid": "A-SESSION"}
    assert config.auth.per_origin == {}


def test_a_host_only_cookie_is_not_given_to_a_subdomain_target(tmp_path) -> None:
    imported = _import_cookies(str(_jar(tmp_path)), None, quiet=True, target_urls=["https://c.test"])
    shared = _scan_config(["https://app.c.test", "https://a.test"], imported=imported)
    assert "https://app.c.test" not in shared.auth.per_origin

    exact = _scan_config(["https://c.test", "https://a.test"], imported=imported)
    assert exact.auth.per_origin["https://c.test"].cookies == {"sid": "C-SESSION"}


def test_a_domain_cookie_is_given_to_a_subdomain_target(tmp_path) -> None:
    imported = _import_cookies(str(_jar(tmp_path)), None, quiet=True, target_urls=["https://a.test"])
    config = _scan_config(["https://app.a.test", "https://b.test"], imported=imported)
    assert config.auth.per_origin["https://app.a.test"].cookies == {"sid": "A-SESSION"}


@pytest.mark.parametrize(
    ("kwargs", "supplied", "expected"),
    [
        ({"bearer_token": "token"}, ("bearer_token",), "--bearer-token"),
        ({"basic_auth": "user:password"}, ("basic_auth",), "--basic-auth"),
        ({"cookies": ["sid=typed"]}, ("cookie",), "--cookie"),
        ({"headers": ["X-Auth: typed"]}, ("header",), "--header"),
    ],
)
def test_credentials_without_a_host_are_refused_for_several_targets(
    kwargs: dict[str, object], supplied: tuple[str, ...], expected: str,
) -> None:
    """A credential the operator typed carries no host, so it cannot be attributed.

    Broadcasting it would hand each target the others' session, and silently dropping it would
    leave an unauthenticated scan with no stated reason, so the run is refused instead.
    """
    with pytest.raises(click.UsageError) as error:
        _scan_config(["https://a.test", "https://b.test"], supplied=supplied, **kwargs)  # type: ignore[arg-type]
    message = str(error.value)
    assert expected in message
    assert "--share-credentials-across-targets" in message
    assert "auth.per_origin" in message


def test_sharing_credentials_across_targets_is_explicit_and_recorded() -> None:
    config = _scan_config(["https://a.test", "https://b.test"], supplied=("bearer_token",),
                          bearer_token="sso-token", share=True)
    assert config.auth.share_across_targets is True
    for origin in ("https://a.test", "https://b.test"):
        assert config.auth.per_origin[origin].bearer_token == "sso-token"


def test_shared_credentials_do_not_displace_a_target_s_own_cookies(tmp_path) -> None:
    imported = _import_cookies(str(_jar(tmp_path)), None, quiet=True,
                               target_urls=["https://a.test", "https://b.test"])
    config = _scan_config(["https://a.test", "https://b.test"], supplied=("bearer_token",),
                          bearer_token="sso-token", imported=imported, share=True)
    entry = config.auth.per_origin["https://a.test"]
    assert entry.cookies == {"sid": "A-SESSION"} and entry.bearer_token == "sso-token"


def test_a_cookie_header_string_has_no_host_and_stays_run_wide() -> None:
    """A typed ``Cookie:`` string cannot be attributed, so it is treated like a ``-c`` flag."""
    imported = _import_cookies("sid=typed; csrf=value", None, quiet=True,
                               target_urls=["https://a.test"])
    assert all(not record.domain for record in imported)
    config = _scan_config(["https://a.test"], imported=imported)
    assert config.auth.cookies == {"sid": "typed", "csrf": "value"}
    assert config.auth.per_origin == {}


def test_a_default_configuration_still_serializes_without_the_new_keys() -> None:
    """Resume fingerprints, the parse-cache identity and release evidence hash this key set."""
    assert Config().to_dict()["auth"] == {
        "cookies": {}, "headers": {}, "bearer_token": None, "basic_auth": None,
    }


@pytest.mark.parametrize(
    ("flags", "expected"),
    [
        (["session=abc123", "csrftoken=xyz"], {"session": "abc123", "csrftoken": "xyz"}),
        # One flag may carry several cookies the way a `Cookie` header does.
        (["session=abc123; csrftoken=xyz"], {"session": "abc123", "csrftoken": "xyz"}),
        (["session=abc123;", "token=a=b"], {"session": "abc123", "token": "a=b"}),
    ],
)
def test_each_cookie_flag_may_carry_several_cookies(flags: list[str], expected: dict[str, str]) -> None:
    config = _scan_config(["https://a.test/"], supplied=("cookie",), cookies=flags)

    assert config.auth.cookies == expected


def test_a_cookie_header_flag_becomes_the_request_cookie_jar() -> None:
    config = _scan_config(
        ["https://a.test/"],
        supplied=("cookie", "header"),
        cookies=["session=from-flag"],
        headers=["Cookie: session=from-header; csrftoken=xyz"],
    )

    assert config.auth.request_cookies() == {"session": "from-flag", "csrftoken": "xyz"}


def test_the_binding_summary_counts_shared_cookie_header_pairs(monkeypatch) -> None:
    from io import StringIO

    from rich.console import Console

    import bundleInspector.cli as cli_module

    output = StringIO()
    monkeypatch.setattr(cli_module, "console", Console(file=output, width=200))
    config = _build_config(
        ctx=_context("header"),
        urls=["https://a.test", "https://b.test"],
        scope_domains=[],
        cookies=[],
        headers=["Cookie: sso=one; csrftoken=two"],
        depth=3,
        rate_limit=1.0,
        headless=False,
        output_format="json",
        output_file=None,
        verbose=False,
        debug=False,
        quiet=False,
        share_credentials_across_targets=True,
    )

    for origin in ("https://a.test", "https://b.test"):
        assert config.auth.per_origin[origin].request_cookies() == {"sso": "one", "csrftoken": "two"}
    # Two pairs on each of two targets: the count is the jar the lanes send.
    assert "Bound 4 cookies to 2 targets" in output.getvalue()
