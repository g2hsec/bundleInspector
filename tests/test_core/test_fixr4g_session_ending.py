"""FIX-R4G R4-06: the session-ending predicate knows the common synonyms and never reads only
part of a target.

`session/delete`, `sessions/invalidate`, `clear-session`, `auth/invalidate`, `deauth`,
`profile/delete`, `users/me/delete`, ... end the session (or the account) like `logout`; a target
longer than the bound the predicate reads is treated as session-ending instead of being judged on
a prefix.
"""

from __future__ import annotations

import pytest

from bundleInspector.core.security import (
    _SESSION_TARGET_MAX_CHARS,
    is_session_ending_label,
    is_session_ending_target,
)

SESSION_SYNONYMS = [
    "/session/delete",
    "/sessions/invalidate",
    "/session/clear",
    "/api/session/expire",
    "/auth/invalidate",
    "/user/deauthenticate",
    "/deauth",
    "/clear-session",
    "/profile/delete",
    "/users/me/delete",
    "/sessions/42/invalidate",
    "/api/v2/session?action=expire",
    "/invalidateSession",
    "/session/close",
    "/sessions/remove",
    "/tokens/42/invalidate",
    "/auth/token/expire",
    "/oauth/deauthorize",
    "/de-auth",
    "/deAuthenticate",
    "/me/delete",
    "/profiles/7/remove",
    "/admin/users/42/delete",
    "/settings/profile/deactivate",
]
STILL_NAVIGABLE = [
    "/session/expired",
    "/session-timeout-help",
    "/sessions",
    "/auth/login",
    "/auth/callback",
    "/oauth2/authorize",
    "/token/refresh",
    "/tokens",
    "/users/42",
    "/users/42/settings",
    "/profile/edit",
    "/profile",
    "/me",
    "/user/settings/notifications",
    "/de/auth/login",
    "/?lang=de&auth=1",
    "/delete",
    "/clear",
    "/remove-filter",
    "/close",
    "/endpoint",
    "/accounting/close-period",
    "/users-guide/removal-of-stains",
    "/profiler/end",
]


@pytest.mark.parametrize("target", SESSION_SYNONYMS)
def test_session_and_account_ending_synonyms_are_recognised(target) -> None:
    assert is_session_ending_target(target) is True
    assert is_session_ending_target("https://app.example" + target) is True


@pytest.mark.parametrize("target", STILL_NAVIGABLE)
def test_ordinary_paths_with_the_same_words_stay_navigable(target) -> None:
    assert is_session_ending_target(target) is False


@pytest.mark.parametrize(
    "target",
    [
        "/ｌｏｇｏｕｔ",                     # fullwidth "logout"
        "/%EF%BD%8C%EF%BD%8F%EF%BD%87%EF%BD%8F%EF%BD%95%EF%BD%94",  # the same, percent-encoded
        "/session／clear",                                         # fullwidth solidus
    ],
)
def test_compatibility_forms_are_read_as_a_normalising_server_reads_them(target) -> None:
    assert is_session_ending_target(target) is True


def test_an_ending_word_past_the_old_4096_character_prefix_is_found() -> None:
    target = "/x?" + "a=" + "b" * 5000 + "&next=/logout"
    assert len(target) > 4096
    assert len(target) <= _SESSION_TARGET_MAX_CHARS
    assert is_session_ending_target(target) is True
    assert is_session_ending_target(target.replace("/logout", "/home")) is False


def test_a_target_longer_than_the_read_bound_is_never_opened() -> None:
    ordinary = "/" + "a" * (_SESSION_TARGET_MAX_CHARS - 1)
    assert len(ordinary) == _SESSION_TARGET_MAX_CHARS
    assert is_session_ending_target(ordinary) is False
    assert is_session_ending_target(ordinary + "a") is True
    # Normalisation that grows a target past the bound fails closed the same way.
    assert is_session_ending_target("/" + "ﷺ" * 1000) is True


@pytest.mark.parametrize(
    ("label", "ends"),
    [
        ("Clear session", True),
        ("Invalidate all sessions", True),
        ("Delete my profile", True),
        ("Remove user", True),
        ("De-authenticate this device", True),
        ("Ｌｏｇｏｕｔ", True),  # fullwidth "Logout"
        ("Close", False),
        ("Remember me", False),
        ("Profile settings", False),
        ("Session details", False),
    ],
)
def test_labels_announcing_the_new_actions(label, ends) -> None:
    assert is_session_ending_label(label) is ends


def test_an_overlong_label_fails_closed() -> None:
    assert is_session_ending_label("Open " + "x" * _SESSION_TARGET_MAX_CHARS) is True
