"""``scripts/update_server_catalog.py``: what it refuses, and how it builds the address sets."""

from __future__ import annotations

import ipaddress
import json
import re
from typing import Any

import pytest

from bundleInspector.core.server_info import catalog as model
from bundleInspector.core.server_info.catalog import read_catalog_files
from scripts import update_server_catalog as updater

EDGE = "signatures_edge.json"


def changed(file: str, change: Any) -> dict[str, bytes]:
    contents = dict(read_catalog_files())
    document = json.loads(contents[file])
    change(document)
    contents[file] = updater.render(document).encode()
    return contents


def signature(document: dict[str, Any], identifier: str = "edge.header.cf-ray") -> dict[str, Any]:
    return next(entry for entry in document["signatures"] if entry["id"] == identifier)


def test_the_packaged_catalogue_is_in_order(capsys: pytest.CaptureFixture[str]) -> None:
    assert updater.check_catalog(read_catalog_files()) == []
    assert updater.main(["--check"]) == 0
    assert model.CATALOG_VERSION in capsys.readouterr().out


# --- patterns --------------------------------------------------------------------------------------


@pytest.mark.parametrize(("pattern", "field", "problem"), [
    ("^a*$", "header:x", "upper limit"), ("^a+$", "header:x", "upper limit"), ("^a{2,}$", "header:x", "upper limit"),
    ("nginx", "header:server", "whole value"), ("^nginx", "header:server", "whole value"),
    (r"^nginx\$", "header:server", "whole value"), ("^(a)\\1$", "header:x", "backreference"),
    ("^(?<=a)b$", "header:x", "behind"), ("^(?<!a)b$", "header:x", "behind"), ("ab", "body", "fixed characters"),
    ("[a-z]{4}nginx", "body", "fixed characters"), ("nginx|apache", "body", "choice"), ("(", "body", "compile"),
    (r"abcd[a-z]{0,600}", "body", "too many paths"), (r"^(?:\d{1,99}){1,9}$", "header:x", "too many paths"),
])
def test_patterns_that_are_refused(pattern: str, field: str, problem: str) -> None:
    assert any(problem in found for found in updater.pattern_problems(pattern, field))


@pytest.mark.parametrize(("pattern", "field"), [
    (r"^nginx(?:/(?P<version>\d{1,3}(?:\.\d{1,3}){1,3}))?$", "header:server"), ("(?i)^cloudflare$", "header:server"),
    (r"<hr><center>nginx/(?P<version>\d[\d.]{0,10})</center>", "body"), (r"\bwebpackChunk[A-Za-z0-9_$]{0,64}\b", "script:global_prefix"),
    (r"^Status Code: \d{3}; ", "body"),
])
def test_patterns_that_are_allowed(pattern: str, field: str) -> None:
    assert updater.pattern_problems(pattern, field) == []


# --- entries ---------------------------------------------------------------------------------------


@pytest.mark.parametrize(("change", "problem"), [
    (lambda entry: entry["tests"].update(positive=["abc"]), "disagrees"),
    (lambda entry: entry["tests"].update(negative=["8f1c2ab34d5e6f70-ICN"]), "disagrees"),
    (lambda entry: entry["tests"].update(negative=[]), "negative example"),
    (lambda entry: entry.update(false_positives=[]), "false positive"),
    (lambda entry: entry.update(calibration={"correct": 5, "total": 10}), "laboratory"),
    (lambda entry: entry.update(match={"type": "regex", "pattern": "^[0-9a-f]+$"}), "upper limit"),
    (lambda entry: entry.update(source="notes/signatures.md"), "public address"),
    (lambda entry: entry.update(source="https://example.com/references/x"), "public address"),
    (lambda entry: entry.update(source_licence="MIT"), "no notice"),
    (lambda entry: entry.update(source_licence="CC-BY-4.0"), "CC-BY-4.0 outside"),
    (lambda entry: entry.update(source_licence="provider-published"), "provider-published outside"),
])
def test_entries_that_are_refused(change: Any, problem: str) -> None:
    problems = updater.check_catalog(changed(EDGE, lambda document: change(signature(document))))
    assert problems and all("edge.header.cf-ray" in found for found in problems)
    assert any(problem in found for found in problems), problems


def test_a_file_has_one_form() -> None:
    contents = dict(read_catalog_files())
    contents[EDGE] = json.dumps(json.loads(contents[EDGE]), indent=1).encode() + b"\n"
    assert updater.check_catalog(contents) == [f"{EDGE}: not in its normal form"]
    contents[EDGE] = read_catalog_files()[EDGE].replace(b"\n", b"\r\n")
    assert any("LF" in problem for problem in updater.check_catalog(contents))


def test_changed_data_need_a_new_digest(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    contents = changed(EDGE, lambda document: signature(document)["false_positives"].append("one more"))
    monkeypatch.setattr(model, "read_catalog_files", lambda: contents)
    assert updater.main(["--check"]) == 1
    assert "--write-digest" in capsys.readouterr().out


def test_every_licence_has_its_notice() -> None:
    notices = read_catalog_files()["THIRD_PARTY_NOTICES.txt"].decode()
    used = set()
    for name in model.DATA_FILES:
        if name not in {"products.json", "THIRD_PARTY_NOTICES.txt"}:
            used |= set(re.findall(r'"source_licence": "([^"]+)"', read_catalog_files()[name].decode()))
    assert used <= set(model.LICENCES)
    assert used - {"own", "provider-published"} <= set(updater.NOTICE_SOURCES)
    for licence in used & {"MIT", "BSD-2-Clause", "BSD-3-Clause", "CC-BY-4.0"}:
        assert licence in notices or licence.replace("-", " ") in notices, licence


def test_the_laboratory_limit() -> None:
    assert updater.calibrated_limit(30, 30) == 886
    assert updater.calibrated_limit(10, 10) == 722
    assert updater.calibrated_limit(27, 30) < updater.calibrated_limit(30, 30)


# --- address sets ----------------------------------------------------------------------------------


def _downloads(**changes: bytes) -> dict[str, bytes]:
    def pack(value: object) -> bytes:
        return json.dumps(value).encode()

    tags = [{"name": tag, "properties": {"addressPrefixes": [f"20.{number}.0.0/24"]}}
            for number, tag in enumerate(updater._AZURE_TAGS)]
    contents = {address: b"" for address, _ in updater._SOURCES.values()} | {
        updater.AWS: pack({
            "prefixes": [{"ip_prefix": "52.0.0.0/16", "service": "AMAZON"}, {"ip_prefix": "52.0.4.0/24", "service": "EC2"},
                         {"ip_prefix": "52.0.4.0/24", "service": "S3"}, {"ip_prefix": "13.32.0.0/16", "service": "CLOUDFRONT"}],
            "ipv6_prefixes": [{"ipv6_prefix": "2600:9000::/28", "service": "CLOUDFRONT"}]}),
        updater.GOOGLE: pack({"prefixes": [{"ipv4Prefix": "8.8.8.0/24"}, {"ipv6Prefix": "2001:4860::/32"}]}),
        updater.GOOGLE_CLOUD: pack({"prefixes": [{"ipv4Prefix": "34.0.0.0/15"}]}),
        updater.AZURE: pack({"values": tags}),
        updater.CLOUDFLARE: b"104.16.0.0/13\n104.24.0.0/14\n", updater.CLOUDFLARE_V6: b"2606:4700::/32\n",
        updater.AKAMAI: b"<td>23.32.0.0/11</td><td>2600:1400::/24</td> have been removed from support 9.9.9.0/24",
    }
    empty = {
        "fastly": {"addresses": ["151.101.0.0/16"], "ipv6_addresses": ["2a04:4e40::/32"]}, "oracle-cloud": {"regions": [
            {"cidrs": [{"cidr": "129.146.0.0/21"}]}]}, "imperva": {"ipRanges": ["199.83.128.0/21"], "ipv6Ranges": []},
        "github-pages": {"pages": ["185.199.108.0/22"]}, "gcore": {"addresses": ["92.223.84.0/32"], "addresses_v6": []},
        "bunny": ["89.187.162.249"], "vultr": {"subnets": [{"ip_prefix": "45.32.0.0/16"}]},
    }
    for name, (address, _) in updater._SOURCES.items():
        if name in empty:
            contents[address] = pack(empty[name])
        elif "misp" in address:
            contents[address] = pack({"list": [f"5.{len(name)}.0.0/24", "10.0.0.0/8"]})
        elif name == "linode":
            contents[address] = b"# geofeed\n45.33.0.0/17,US,US-TX,Richardson,\n"
    return {**contents, **changes}


def test_address_sets_are_built_from_the_published_lists() -> None:
    sets = updater.build_ranges(_downloads(), "2026-12-27")
    assert sets["cloudflare"]["prefixes"] == ["104.16.0.0/13", "104.24.0.0/14", "2606:4700::/32"]
    assert sets["akamai"]["prefixes"] == ["23.32.0.0/11", "2600:1400::/24"], "networks given back are left out"
    assert sets["digitalocean"]["prefixes"] == ["5.12.0.0/24"], "private networks are left out"
    assert sets["digitalocean"]["source_licence"] == "CC0-1.0"
    assert sets["aws-s3"]["source_licence"] == "provider-published"
    # The same prefix belongs to S3 and EC2; the order of the services decides.
    assert "aws-s3" in sets["aws-ec2"]["narrower"] and "aws-ec2" not in sets["aws-s3"]["narrower"]
    assert {entry["retrieved"] for entry in sets.values()} == {"2026-12-27"}


def test_two_providers_with_the_same_network_stop_the_update() -> None:
    clash = json.dumps({"addresses": ["104.16.0.0/13"], "ipv6_addresses": []}).encode()
    with pytest.raises(SystemExit, match="neither is narrower"):
        updater.build_ranges(_downloads(**{updater._SOURCES["fastly"][0]: clash}), "2026-12-27")


def test_a_large_change_is_reported() -> None:
    def sets(**sizes: int) -> dict[str, Any]:
        return {name: {"prefixes": ["x"] * size} for name, size in sizes.items()}

    assert updater.large_changes(sets(a=100, b=10), sets(a=125, b=10)) == []
    assert updater.large_changes(sets(a=100, b=10), sets(a=131, c=5)) == ["a: 100 -> 131", "b: 10 -> 0", "c: 0 -> 5"]


def test_overlaps_are_found_across_nested_networks() -> None:
    def networks(*prefixes: str) -> list[Any]:
        return [ipaddress.ip_network(prefix) for prefix in prefixes]

    found = updater.find_overlaps({
        "wide": networks("10.0.0.0/8", "2001:db8::/32"), "inner": networks("10.1.0.0/16"), "other": networks("11.0.0.0/8")})
    assert found == {("inner", "wide"): ("10.1.0.0/16", "10.0.0.0/8")}
