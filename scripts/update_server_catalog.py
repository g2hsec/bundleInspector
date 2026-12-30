"""Maintain the packaged server catalogue.

``--check`` verifies structure, patterns, examples, licences and the digest without the network.
``--ranges`` downloads the address lists the providers publish and rebuilds ``network_ranges.json``.
``--write-digest`` records the reviewed content of the data files in ``catalog.py``.
A scan never does any of this: the catalogue only changes with a reviewed commit.
"""

from __future__ import annotations

import argparse
import asyncio
import importlib
import ipaddress
import json
import math
import re
import ssl
import sys
from collections.abc import Callable, Iterable, Mapping, Sequence
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
SOURCE_ROOT = REPO_ROOT / "src"
if str(SOURCE_ROOT) not in sys.path:
    sys.path.insert(0, str(SOURCE_ROOT))

from bundleInspector.core.server_info import catalog as model  # noqa: E402
from bundleInspector.core.server_info.facts import clean_text  # noqa: E402
from bundleInspector.core.server_info.matching import (  # noqa: E402
    ResponseView,
    compare,
    holds,
    matched_groups,
)
from bundleInspector.core.server_info.response_facts import (  # noqa: E402
    ETAG_DECODERS,
    ORDER_RESULTS,
    read_validator,
)

PACKAGE = SOURCE_ROOT / "bundleInspector" / "core" / "server_info"
DATA = PACKAGE / "data"
RANGES = "network_ranges.json"
NOTICES = "THIRD_PARTY_NOTICES.txt"

# --- patterns ---------------------------------------------------------------------------------

MAX_ANCHORED_PATHS = 1_000_000
PATHS_PER_FIXED_CHAR = 128
MIN_FIXED_CHARS = 4
_FORBIDDEN = {
    "GROUPREF": "a backreference", "GROUPREF_IGNORE": "a backreference", "GROUPREF_EXISTS": "a backreference",
    "GROUPREF_LOC_IGNORE": "a backreference", "GROUPREF_UNI_IGNORE": "a backreference",
    "ATOMIC_GROUP": "an atomic group", "POSSESSIVE_REPEAT": "a possessive quantifier",
}


def _pattern_parser() -> Any:
    """The parser of ``re``; private, and named differently before Python 3.11."""
    try:
        return importlib.import_module("re._parser")
    except ImportError:
        return importlib.import_module("sre_parse")


def _count_paths(tree: Iterable[tuple[Any, Any]], problems: list[str], unbounded: int) -> int:
    """Ways to walk through a pattern from one start position, at most just over the limit."""
    total = 1
    for operation, argument in tree:
        name = str(operation)
        ways = 1
        if name in _FORBIDDEN:
            problems.append(f"uses {_FORBIDDEN[name]}")
        elif name in {"MAX_REPEAT", "MIN_REPEAT"}:
            low, high, part = argument
            if int(high) >= unbounded:
                problems.append("has a quantifier without an upper limit")
                high = low
            inner = _count_paths(part, problems, unbounded)
            low, high = int(low), int(high)
            ways = high - low + 1 if inner == 1 else min(
                sum(min(inner, MAX_ANCHORED_PATHS + 1) ** power for power in range(low, min(high, low + 64) + 1)),
                MAX_ANCHORED_PATHS + 1)
        elif name == "BRANCH":
            ways = sum(_count_paths(part, problems, unbounded) for part in argument[1])
        elif name == "SUBPATTERN":
            ways = _count_paths(argument[-1], problems, unbounded)
        elif name in {"ASSERT", "ASSERT_NOT"}:
            if argument[0] < 0:
                problems.append("looks behind")
            ways = _count_paths(argument[1], problems, unbounded)
        total = min(total * ways, MAX_ANCHORED_PATHS + 1)
    return total


def pattern_problems(pattern: str, field: str) -> list[str]:
    """What a pattern of ``field`` breaks; the scanner itself only compiles it."""
    searched = field.partition(":")[0] in model.SEARCH_FIELDS
    text = pattern.removeprefix("(?i)")
    problems: list[str] = []
    parser = _pattern_parser()
    try:
        tree = parser.parse(pattern, re.ASCII)
    except (re.error, OverflowError) as error:
        return [f"does not compile: {error}"]
    paths = _count_paths(tree, problems, int(parser.MAXREPEAT))
    anchored = text.startswith("^")
    if model._has_top_level_choice(text):
        problems.append("starts with a choice")
    if searched:
        literal, _ = model.leading_literal(pattern)
        if not anchored and len(literal) < MIN_FIXED_CHARS:
            problems.append(f"starts with fewer than {MIN_FIXED_CHARS} fixed characters")
        limit = MAX_ANCHORED_PATHS if anchored else PATHS_PER_FIXED_CHAR * len(literal)
    else:
        if not anchored or not text.endswith("$") or text.endswith("\\$"):
            problems.append("does not cover the whole value")
        limit = MAX_ANCHORED_PATHS
    if paths > limit:
        problems.append(f"has too many paths for one position ({paths} > {limit})")
    return list(dict.fromkeys(problems))


# --- examples ---------------------------------------------------------------------------------

EXAMPLE_KEYS = frozenset({"fields", "header_names", "status", "headers"})


def example_agrees(signature: model.Signature, example: str | Mapping[str, Any], catalog: model.Catalog) -> bool:
    """Whether the match of a signature holds for an example; its conditions are tested apart.

    Text is one value of the signature's field. An object lists several fields of one response, the
    header names as spelled, or the status and headers an entity tag is judged from.
    """
    return holds(signature.field, signature.matcher, _example_view(signature, example), catalog) is not None


def _example_view(signature: model.Signature, example: str | Mapping[str, Any]) -> ResponseView:
    if isinstance(example, str):
        return ResponseView(values={signature.field: [example]})
    if not set(example) <= EXAMPLE_KEYS:
        raise ValueError(f"{signature.id}: unknown example keys")
    view = ResponseView(
        values={name: list(values) for name, values in example.get("fields", {}).items()},
        header_names=example.get("header_names", ()))
    if "headers" in example:
        view.decoded = {"validator": read_validator(example["status"], dict(example["headers"]))}
    return view


def _shows_version(
    signature: model.Signature, group: str, example: str | Mapping[str, Any], catalog: model.Catalog,
) -> bool:
    """Whether the version is still readable in what a report keeps of an example."""
    view = _example_view(signature, example)
    for value in view.values.get(signature.field, ()):
        found = compare(signature.matcher, signature.field, value, view, catalog)
        if found is not None:
            kept = found if signature.field.partition(":")[0] in model.SEARCH_FIELDS else value
            if matched_groups(signature, signature.field, clean_text(kept)[0]).get(group):
                return True
    return False


# --- check ------------------------------------------------------------------------------------

NOTICE_SOURCES = {
    "MIT": ("nuclei-templates", "cdncheck", "identYwaf", "EvidenceForge", "Favicons"),
    "BSD-2-Clause": ("recog",), "BSD-3-Clause": ("wafw00f", "graphw00f"),
    "CC0-1.0": ("misp-warninglists",), "CC-BY-4.0": ("can-i-take-over-xyz",), "Apache-2.0": (),
}


def calibrated_limit(correct: int, total: int) -> int:
    """The largest weight a laboratory result supports: the lower end of its 95 % Wilson interval."""
    z = 1.959963984540054
    share = correct / total
    centre = share + z * z / (2 * total)
    margin = z * math.sqrt(share * (1 - share) / total + z * z / (4 * total * total))
    return math.floor(1000 * (centre - margin) / (1 + z * z / total))


def _signature_problems(entry: Mapping[str, Any], signature: model.Signature, catalog: model.Catalog) -> list[str]:
    problems = []
    matchers = [(signature.field, signature.matcher)]
    for name, matcher in (*signature.conditions.present, *signature.conditions.absent):
        if matcher is not None:
            matchers.append((name, matcher))
    for field, matcher in matchers:
        for part in matcher.walk():
            where = part.field or field
            if part.type == "regex":
                problems += [f"pattern {problem}" for problem in pattern_problems(part.data["pattern"], where)]
            elif part.type == "decoder" and part.data["name"] not in ETAG_DECODERS:
                problems.append("unknown decoder")
            elif part.type == "ordered_names" and part.data["result"] not in ORDER_RESULTS:
                problems.append("unknown header order")
            elif part.data.get("value") == "":
                problems.append("compares with an empty text")
            elif where.partition(":")[0] not in model.SEARCH_FIELDS and not str(part.data.get("value", "")).isascii():
                problems.append("compares a name or a header with text that is not ASCII")
            if where == "header_name" and "value" in part.data and part.data["value"] != part.data["value"].lower():
                problems.append("header names are compared in lower case")
    tests = entry["tests"]
    if set(tests) != {"positive", "negative"} or not tests["positive"] or not tests["negative"]:
        problems.append("needs a positive and a negative example")
    else:
        for wanted, examples in ((True, tests["positive"]), (False, tests["negative"])):
            problems += [
                f"{'positive' if wanted else 'negative'} example {example!r} disagrees"
                for example in examples if example_agrees(signature, example, catalog) is not wanted]
    calibration = entry["calibration"]
    if calibration is not None and signature.supports and (
            max(weight for _, _, weight in signature.supports)
            > calibrated_limit(calibration["correct"], calibration["total"])):
        problems.append("weight over its laboratory result")
    if signature.weight_class and not entry["false_positives"]:
        problems.append("names no false positive")
    group = (signature.versions or {}).get("group")
    if group and not any(
            part.type == "regex" and f"(?P<{group}>" in part.data["pattern"] for part in signature.matcher.walk()):
        problems.append("has no such version group")
    elif group and not any(_shows_version(signature, group, example, catalog) for example in tests["positive"]):
        problems.append("no positive example shows its version")
    return problems


def _source_problems(name: str, where: str, entry: Mapping[str, Any], notices: str) -> list[str]:
    problems = []
    licence, source = entry["source_licence"], entry["source"]
    if licence not in model.LICENCES:
        problems.append("unknown licence")
    if licence == "CC-BY-4.0" and name != "takeover_services.json":
        problems.append("CC-BY-4.0 outside takeover_services.json")
    if licence == "provider-published" and name != RANGES:
        problems.append(f"provider-published outside {RANGES}")
    if licence in NOTICE_SOURCES:
        project = next((project for project in NOTICE_SOURCES[licence] if project in source), None)
        if project is None or project not in notices:
            problems.append("no notice for its source")
    if not re.fullmatch(r"https://[^\s/]+/\S*", source) or "references/" in source:
        problems.append("source is not a public address")
    if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", entry["retrieved"]):
        problems.append("retrieved is not a date")
    return [f"{name}: {where}: {problem}" for problem in problems]


def check_catalog(contents: Mapping[str, bytes]) -> list[str]:
    """Everything wrong with the data files, apart from the digest."""
    try:
        catalog = model.parse_catalog(contents)
    except model.ServerCatalogError as error:
        return [str(error)]
    notices = contents[NOTICES].decode("utf-8")
    problems = []
    for name in model.DATA_FILES:
        text = contents[name].decode("utf-8")
        if "\r" in text or text.startswith("\ufeff") or not text.endswith("\n"):
            problems.append(f"{name}: not UTF-8 text with LF line ends")
        if name == NOTICES:
            continue
        document = json.loads(text)
        if text != render(document):
            problems.append(f"{name}: not in its normal form")
        (body,) = (value for key, value in document.items() if key != "schema")
        if name == "products.json":
            continue
        for where, entry in body.items() if isinstance(body, dict) else ((item["id"], item) for item in body):
            problems += _source_problems(name, where, entry, notices)
            if where in catalog.signatures and name in model.SIGNATURE_FILES:
                problems += [f"{name}: {where}: {problem}"
                             for problem in _signature_problems(entry, catalog.signatures[where], catalog)]
    return problems


def ended_signatures(contents: Mapping[str, bytes]) -> list[str]:
    return sorted(name for name, signature in model.parse_catalog(contents).signatures.items() if not signature.supports)


# --- files ------------------------------------------------------------------------------------


def render(document: Mapping[str, Any]) -> str:
    """One entry per line, so that a review shows the entries that changed."""
    (key, body), = ((key, value) for key, value in document.items() if key != "schema")

    def line(value: object) -> str:
        return json.dumps(value, ensure_ascii=False, separators=(", ", ": "))

    if isinstance(body, dict):
        opening, closing, lines = "{", "}", [f"{line(name)}: {line(entry)}" for name, entry in body.items()]
    else:
        opening, closing, lines = "[", "]", [line(entry) for entry in body]
    inside = "\n" + ",\n".join(lines) + "\n" if lines else ""
    return f'{{"schema": {document["schema"]}, {line(key)}: {opening}{inside}{closing}}}\n'


def write_text(path: Path, text: str) -> None:
    path.write_bytes(text.encode("utf-8"))


def write_digest(version: str | None) -> None:
    path = PACKAGE / "catalog.py"
    source = path.read_text(encoding="utf-8")
    values = {"CATALOG_SHA256": model.catalog_digest(model.read_catalog_files())}
    if version is not None:
        values["CATALOG_VERSION"] = version
    for name, value in values.items():
        source, count = re.subn(rf'(?m)^{name} = "[^"]*"$', f'{name} = "{value}"', source)
        if count != 1:
            raise SystemExit(f"{name} was not found in {path}")
    write_text(path, source)


# --- address ranges ---------------------------------------------------------------------------

AWS = "https://ip-ranges.amazonaws.com/ip-ranges.json"
GOOGLE = "https://www.gstatic.com/ipranges/goog.json"
GOOGLE_CLOUD = "https://www.gstatic.com/ipranges/cloud.json"
AZURE = "https://www.microsoft.com/en-us/download/details.aspx?id=56519"
CLOUDFLARE = "https://www.cloudflare.com/ips-v4"
CLOUDFLARE_V6 = "https://www.cloudflare.com/ips-v6"
AKAMAI = "https://techdocs.akamai.com/origin-ip-acl/docs/update-your-origin-server"
SUCURI = "https://docs.sucuri.net/website-firewall/sucuri-firewall-troubleshooting-guide/"
MISP = "https://raw.githubusercontent.com/MISP/misp-warninglists/main/lists/{}/list.json"
CHANGE_LIMIT = 0.30
MAX_DOWNLOAD_BYTES = 32 * 1024 * 1024
# A list of the networks of single customers (Hetzner names 150,000) adds nothing: the larger IPv6
# networks of such a list are kept. An address that is in no set says nothing.
MANY_PREFIXES = 20_000
MAX_IPV6_PREFIX = 56
# Published in a document, not as a list a program can read.
_SUCURI_PREFIXES = ("192.88.134.0/23", "185.93.228.0/22", "66.248.200.0/22", "208.109.0.0/22", "2a02:fe80::/29")
_AWS_SERVICES = {"CLOUDFRONT": "cloudfront", "GLOBALACCELERATOR": "aws-global-accelerator", "S3": "aws-s3",
                 "EC2": "aws-ec2"}
_AZURE_TAGS = {
    "AzureFrontDoor.Frontend": "azure-front-door", "AppService": "azure-app-service",
    "ApiManagement": "azure-api-management", "AzureTrafficManager": "azure-traffic-manager",
    "Storage": "azure-storage", "AzureCloud": "azure",
}
# The narrower services first.
SERVICE_ORDER: dict[str, tuple[str, ...]] = {
    "aws": ("cloudfront", "aws-global-accelerator", "aws-s3", "aws-ec2", "aws"),
    "google": ("google-cloud", "google-services"),
    "azure": tuple(_AZURE_TAGS.values()),
}


def _json(content: bytes) -> Any:
    return json.loads(content.decode("utf-8-sig"))


def _aws(content: bytes) -> dict[str, list[str]]:
    data = _json(content)
    found: dict[str, list[str]] = {name: [] for name in SERVICE_ORDER["aws"]}
    for key, prefix in (("prefixes", "ip_prefix"), ("ipv6_prefixes", "ipv6_prefix")):
        for entry in data[key]:
            found[_AWS_SERVICES.get(entry["service"], "aws")].append(entry[prefix])
    return found


def _google(content: bytes) -> list[str]:
    return [entry.get("ipv4Prefix") or entry["ipv6Prefix"] for entry in _json(content)["prefixes"]]


def _azure(content: bytes) -> dict[str, list[str]]:
    tags = {entry["name"]: entry["properties"]["addressPrefixes"] for entry in _json(content)["values"]}
    return {name: list(tags[tag]) for tag, name in _AZURE_TAGS.items()}


def _akamai(content: bytes) -> list[str]:
    """The current list comes before the one of ranges that Akamai gave back."""
    text = content.decode("utf-8").partition("have been removed from support")[0]
    found = re.findall(r"(?<![\d.])\d{1,3}(?:\.\d{1,3}){3}/\d{1,2}|\b[0-9a-f]{4}:[0-9a-f:]{1,30}::/\d{1,3}", text)
    return sorted(set(found))


def _geofeed(content: bytes) -> list[str]:
    lines = content.decode("utf-8").splitlines()
    return [line.partition(",")[0].strip() for line in lines if line.strip() and not line.startswith("#")]


_SOURCES: dict[str, tuple[str, Callable[[bytes], Sequence[str]]]] = {
    "fastly": ("https://api.fastly.com/public-ip-list",
               lambda content: [*_json(content)["addresses"], *_json(content)["ipv6_addresses"]]),
    "oracle-cloud": ("https://docs.oracle.com/en-us/iaas/tools/public_ip_ranges.json",
                     lambda content: [cidr["cidr"] for region in _json(content)["regions"] for cidr in region["cidrs"]]),
    "imperva": ("https://my.imperva.com/api/integration/v1/ips",
                lambda content: [*_json(content)["ipRanges"], *_json(content)["ipv6Ranges"]]),
    "github-pages": ("https://api.github.com/meta", lambda content: _json(content)["pages"]),
    "gcore": ("https://api.gcore.com/cdn/public-ip-list",
              lambda content: [*_json(content)["addresses"], *_json(content)["addresses_v6"]]),
    "bunny": ("https://bunnycdn.com/api/system/edgeserverlist", _json),
    "linode": ("https://geoip.linode.com/", _geofeed),
    "vultr": ("https://geofeed.constant.com/?json",
              lambda content: [entry["ip_prefix"] for entry in _json(content)["subnets"]]),
    "akamai": (AKAMAI, _akamai),
    **{name: (MISP.format(name), lambda content: _json(content)["list"]) for name in ("digitalocean", "hetzner", "cdn77")},
}


async def _download(addresses: Iterable[str]) -> dict[str, bytes]:
    import httpx

    # The certificates the system trusts, so that this also works behind an inspecting proxy.
    async with httpx.AsyncClient(timeout=60, follow_redirects=True, verify=ssl.create_default_context()) as client:
        async def one(address: str) -> tuple[str, bytes]:
            response = await client.get(address)
            response.raise_for_status()
            if len(response.content) > MAX_DOWNLOAD_BYTES:
                raise SystemExit(f"{address} is too large")
            return address, response.content

        return dict(await asyncio.gather(*(one(address) for address in addresses)))


def _networks(prefixes: Iterable[str]) -> list[Any]:
    """Public networks of a list, joined where they touch."""
    parsed = [ipaddress.ip_network(prefix, strict=False) for prefix in prefixes]
    public = [network for network in parsed if network.is_global and (
        network.version == 4 or network.prefixlen <= MAX_IPV6_PREFIX or len(parsed) < MANY_PREFIXES)]
    joined: list[Any] = []
    for version in (4, 6):
        same: list[Any] = [network for network in public if network.version == version]
        joined += ipaddress.collapse_addresses(same)
    return joined


def find_overlaps(sets: Mapping[str, Sequence[Any]]) -> dict[tuple[str, str], tuple[str, str]]:
    """Pairs of sets that share addresses, the one with the longer prefix first, with one example."""
    found: dict[tuple[str, str], tuple[str, str]] = {}
    entries = sorted(
        ((network.version, int(network.network_address), -int(network.broadcast_address), name, network)
         for name, networks in sets.items() for network in networks), key=lambda entry: entry[:4])
    open_entries: list[tuple[int, int, int, str, Any]] = []
    for entry in entries:
        open_entries = [known for known in open_entries if known[0] == entry[0] and -known[2] >= entry[1]]
        for known in open_entries:
            if known[3] != entry[3]:
                found.setdefault((entry[3], known[3]), (str(entry[4]), str(known[4])))
        open_entries.append(entry)
    return found


def _narrower_sets(sets: Mapping[str, Sequence[Any]]) -> dict[str, list[str]]:
    """For every set the ones that win an address both have.

    Within a provider the order of its services decides, never the length of a prefix: S3 and EC2
    share prefixes. Between providers the longer prefix wins, which has to be the same everywhere.
    """
    narrower: dict[str, set[str]] = {name: set() for name in sets}
    for names in SERVICE_ORDER.values():
        for index, name in enumerate(names):
            narrower[name].update(names[:index])
    provider = {name: key for key, names in SERVICE_ORDER.items() for name in names}
    overlaps = find_overlaps(sets)
    for (inner, outer), example in overlaps.items():
        if provider.get(inner, inner) == provider.get(outer, outer):
            continue
        if (outer, inner) in overlaps or example[0] == example[1]:
            raise SystemExit(f"{inner} and {outer} share addresses and neither is narrower: {example}")
        narrower[outer].add(inner)
    return {name: sorted(names) for name, names in narrower.items()}


def build_ranges(contents: Mapping[str, bytes], retrieved: str) -> dict[str, dict[str, Any]]:
    """The sets of ``network_ranges.json`` from the downloaded lists (address -> content)."""
    listed: dict[str, tuple[str, Iterable[str]]] = {
        **{name: (AWS, found) for name, found in _aws(contents[AWS]).items()},
        "google-services": (GOOGLE, _google(contents[GOOGLE])),
        "google-cloud": (GOOGLE_CLOUD, _google(contents[GOOGLE_CLOUD])),
        **{name: (AZURE, found) for name, found in _azure(contents[AZURE]).items()},
        "cloudflare": (CLOUDFLARE, [
            line for address in (CLOUDFLARE, CLOUDFLARE_V6) for line in contents[address].decode().split()]),
        "sucuri-origin": (SUCURI, _SUCURI_PREFIXES),
        **{name: (address, read(contents[address])) for name, (address, read) in _SOURCES.items()},
    }
    networks = {name: _networks(prefixes) for name, (_, prefixes) in listed.items()}
    narrower = _narrower_sets(networks)
    return {
        name: {
            "source": listed[name][0],
            "source_licence": "CC0-1.0" if "misp-warninglists" in listed[name][0] else "provider-published",
            "retrieved": retrieved, "narrower": narrower[name], "prefixes": [str(network) for network in networks[name]],
        } for name in sorted(networks)
    }


def large_changes(before: Mapping[str, Any], after: Mapping[str, Any]) -> list[str]:
    """Sets whose number of entries moved by more than the limit; a mistake looks like this too."""
    found = []
    for name in sorted({*before, *after}):
        old, new = (len(sets[name]["prefixes"]) if name in sets else 0 for sets in (before, after))
        if not new or abs(new - old) > CHANGE_LIMIT * old:
            found.append(f"{name}: {old} -> {new}")
    return found


async def download_ranges() -> dict[str, bytes]:
    addresses = [AWS, GOOGLE, GOOGLE_CLOUD, AZURE, CLOUDFLARE, CLOUDFLARE_V6, *(address for address, _ in _SOURCES.values())]
    contents = await _download(addresses)
    # The file name carries a date, so its address has to be read from the page.
    found = re.search(rb'https://download\.microsoft\.com/[^"\s]+/ServiceTags_Public_\d{8}\.json', contents[AZURE])
    if found is None:
        raise SystemExit("the Azure page names no service tag file")
    file_address = found.group().decode()
    contents[AZURE] = (await _download([file_address]))[file_address]
    return contents


def update_ranges(accept: bool) -> int:
    before = json.loads((DATA / RANGES).read_text(encoding="utf-8"))["sets"]
    after = build_ranges(asyncio.run(download_ranges()), datetime.now(timezone.utc).date().isoformat())
    changes = large_changes(before, after)
    if changes and not accept:
        print("Not written. These sets changed by more than 30 %:", *changes, sep="\n  ")
        print("Compare them with the published lists, then repeat with --accept-changes.")
        return 1
    write_text(DATA / RANGES, render({"schema": model.CATALOG_SCHEMA, "sets": after}))
    print(*(f"{name}: {len(entry['prefixes'])}" for name, entry in after.items()), sep="\n")
    return 0


def main(arguments: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--check", action="store_true", help="verify the data files; no network")
    mode.add_argument("--ranges", action="store_true", help="download the published address lists")
    mode.add_argument("--write-digest", action="store_true", help="record the reviewed data files")
    parser.add_argument("--accept-changes", action="store_true", help="with --ranges: write large changes too")
    parser.add_argument("--catalog-version", metavar="YYYY.MM.N", help="with --write-digest: the new version")
    options = parser.parse_args(arguments)
    if options.ranges:
        return update_ranges(options.accept_changes)
    contents = model.read_catalog_files()
    problems = check_catalog(contents)
    if options.write_digest and not problems:
        write_digest(options.catalog_version)
        print(f"CATALOG_SHA256 = {model.catalog_digest(contents)}")
        return 0
    if not options.write_digest and model.catalog_digest(contents) != model.CATALOG_SHA256:
        problems.append("the data files differ from CATALOG_SHA256; review them and run --write-digest")
    if problems:
        print(*problems, sep="\n")
        return 1
    print(f"server catalogue {model.CATALOG_VERSION}: {len(model.parse_catalog(contents).signatures)} signatures")
    for name in ended_signatures(contents):
        print(f"  ended, supports no product: {name}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
