"""FIX-R4G R4-07 and R4-06: metadata endpoints stay blocked under the private-IP opt-in, and the
session-ending predicate knows the common synonyms and never reads only part of a target.

R4-07: `--allow-private-ips` admits IPv6 ULA and CGNAT space, where cloud metadata services live
(AWS IMDS over IPv6 `fd00:ec2::254`, Alibaba `100.100.100.200`), and Azure's WireServer sits in
public space. Those exact addresses - and every IPv6 form that embeds one of the IPv4 ones - are
refused with or without the opt-in, while their neighbours follow the ordinary range rules.

R4-06: `session/delete`, `sessions/invalidate`, `clear-session`, `auth/invalidate`, `deauth`,
`profile/delete`, `users/me/delete`, ... end the session (or the account) like `logout`; a target
longer than the bound the predicate reads is treated as session-ending instead of being judged on
a prefix.
"""

from __future__ import annotations

import ipaddress
import socket

import pytest

from bundleInspector.core.safe_http import UnsafeNetworkTarget, _resolve_validated_addresses
from bundleInspector.core.security import (
    _SESSION_TARGET_MAX_CHARS,
    CLOUD_METADATA_NETWORKS,
    is_host_blocked,
    is_ip_blocked,
    is_session_ending_label,
    is_session_ending_target,
    is_url_safe,
    resolve_and_validate_host,
)

METADATA_ADDRESSES = [str(network.network_address) for network in CLOUD_METADATA_NETWORKS]
METADATA_IPV4 = [address for address in METADATA_ADDRESSES if ":" not in address]
METADATA_IN_ADMITTED_RANGES = ["fd00:ec2::254", "fd00:ec2::23", "fd20:ce::254", "100.100.100.200"]


def _url_host(address: str) -> str:
    return f"[{address}]" if ":" in address else address


def _embedded_forms(ipv4: str) -> list[str]:
    value = int(ipaddress.IPv4Address(ipv4))
    high, low = value >> 16, value & 0xFFFF
    return [
        f"64:ff9b::{high:x}:{low:x}",                      # NAT64 well-known prefix (RFC 6052)
        f"64:ff9b:1::{high:x}:{low:x}",                    # local-use NAT64, /96 placement (RFC 8215)
        f"2002:{high:x}:{low:x}::1",                       # 6to4
        f"::ffff:{ipv4}",                                  # IPv4-mapped
        f"::{high:x}:{low:x}",                             # IPv4-compatible (deprecated)
        f"fe80::5efe:{high:x}:{low:x}",                    # ISATAP
        f"2001:db8:1::5efe:{high:x}:{low:x}",              # ISATAP under a documentation prefix
    ]


def test_the_metadata_set_names_the_endpoints_the_review_and_docs_list() -> None:
    assert set(METADATA_ADDRESSES) == {
        "169.254.169.254", "169.254.170.2", "169.254.170.23", "169.254.0.23", "100.100.100.200",
        "192.0.0.192", "168.63.129.16", "fd00:ec2::254", "fd00:ec2::23", "fd20:ce::254",
    }
    # Exact addresses only: no ordinary internal host shares a block with them.
    assert all(network.num_addresses == 1 for network in CLOUD_METADATA_NETWORKS)


@pytest.mark.parametrize("allow_private_ips", [False, True])
@pytest.mark.parametrize("address", METADATA_ADDRESSES)
def test_every_metadata_address_is_blocked_with_or_without_the_opt_in(address, allow_private_ips) -> None:
    assert is_ip_blocked(address, allow_private_ips) is True
    assert is_host_blocked(address, allow_private_ips) is True
    safe, reason = is_url_safe(f"http://{_url_host(address)}/latest/meta-data/", resolve_dns=False,
                               allow_private_ips=allow_private_ips)
    assert (safe, reason) == (False, f"Blocked host: {address}")


@pytest.mark.parametrize("address", METADATA_IN_ADMITTED_RANGES)
def test_metadata_inside_an_admitted_range_was_the_gap(address) -> None:
    # The range itself is admitted by the opt-in; only the metadata address inside it is refused.
    network = ipaddress.ip_network(f"{address}/{120 if ':' in address else 24}", strict=False)
    neighbour = str(next(host for host in network.hosts() if str(host) != address))
    assert is_ip_blocked(neighbour, allow_private_ips=True) is False
    assert is_ip_blocked(address, allow_private_ips=True) is True


@pytest.mark.parametrize("allow_private_ips", [False, True])
@pytest.mark.parametrize(
    "form", [form for ipv4 in METADATA_IPV4 for form in _embedded_forms(ipv4)]
)
def test_ipv6_forms_embedding_a_metadata_address_are_blocked(form, allow_private_ips) -> None:
    assert is_ip_blocked(form, allow_private_ips) is True
    assert is_url_safe(f"http://[{form}]/", resolve_dns=False, allow_private_ips=allow_private_ips)[0] is False


@pytest.mark.parametrize(
    "host",
    [
        "1684301000",              # 100.100.100.200 as one decimal number
        "0x646464c8",              # hexadecimal
        "0144.0144.0144.0310",     # octal octets
        "100.6579400",             # two-part short form
        "fd00:ec2::254%25eth0",    # zone identifier
        "FD00:0EC2:0000:0000:0000:0000:0000:0254",
    ],
)
def test_alternate_spellings_of_metadata_addresses_are_blocked(host) -> None:
    url_host = f"[{host}]" if ":" in host else host
    assert is_url_safe(f"http://{url_host}/", resolve_dns=False, allow_private_ips=True)[0] is False


@pytest.mark.parametrize(
    "address", ["100.100.100.201", "100.64.0.1", "fd00:ec2::255", "fd00:ec2::1", "fd20:ce::253", "10.0.0.5",
                "192.168.1.10", "64:ff9b::a00:5"],
)
def test_ordinary_private_addresses_keep_following_the_opt_in(address) -> None:
    assert is_ip_blocked(address, allow_private_ips=False) is True
    assert is_ip_blocked(address, allow_private_ips=True) is False


def test_public_neighbours_of_the_azure_wireserver_stay_public() -> None:
    assert is_ip_blocked("168.63.129.15") is False
    assert is_ip_blocked("168.63.129.17") is False
    assert is_ip_blocked("168.63.129.16") is True


@pytest.mark.parametrize("answer", ["fd00:ec2::254", "100.100.100.200", "64:ff9b::6464:64c8"])
def test_a_name_resolving_to_a_metadata_address_is_refused_at_connect_time(monkeypatch, answer) -> None:
    family = socket.AF_INET6 if ":" in answer else socket.AF_INET

    def fake_getaddrinfo(host, port, *args, **kwargs):
        return [(family, socket.SOCK_STREAM, 6, "", (answer, port or 0))]

    monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo)
    with pytest.raises(UnsafeNetworkTarget, match="resolved to a blocked address"):
        _resolve_validated_addresses("internal-app.example", 443, True)
    assert resolve_and_validate_host("internal-app.example", allow_private_ips=True) is False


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
