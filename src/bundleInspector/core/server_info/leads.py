"""What the responses of the collection tell about where a probe is useful.

Collected only for the probe groups that were switched on, kept per origin and within limits, and
part of the checkpoint: a resumed scan does not collect again. What stays under a limit never depends
on the order in which the responses arrived.
"""

from __future__ import annotations

import base64
import binascii
import ipaddress
import re
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field, fields
from typing import TYPE_CHECKING, Any
from urllib.parse import unquote_to_bytes, urljoin, urlsplit

from bundleInspector.core.server_info.facts import clean_text

if TYPE_CHECKING:
    from bundleInspector.core.server_info.page_facts import Document

MAX_LINK_CHARS = 2048
MAX_ICONS = 8
MAX_FILES = 4
MAX_ADDRESSES = 32
MAX_ASSETS = 64
MAX_SERVICES = 32
MIN_FILE_BYTES = 200  # two ranges with room between them; lighttpd joins ranges closer than 80 bytes
AUTHENTICATED_RANK = 2
STATIC_FILE = re.compile(
    r"\.(?:avif|bmp|css|gif|ico|jpe?g|js|map|mjs|pdf|png|svg|ttf|txt|webp|woff2?|xml|zip)$", re.IGNORECASE)
# A file name that carries a hash of its content: the same name elsewhere is the same file.
_HASHED_NAME = re.compile(r"[-._](?=[A-Za-z0-9_-]{0,31}\d)(?=[A-Za-z0-9_-]{0,31}[A-Za-z])[A-Za-z0-9_-]{8,64}\.[a-z0-9]{2,5}$")
_LINK = re.compile(r"<link(?=[\s/>])[^>]{0,65536}>", re.IGNORECASE)
_BASE = re.compile(r"<base(?=[\s/>])[^>]{0,4096}>", re.IGNORECASE)
_REL = re.compile(r"""\srel\s{0,8}=\s{0,8}(?:"([^"]{0,256})"|'([^']{0,256})'|([^\s"'>]{1,256}))""", re.IGNORECASE)
_HREF = re.compile(r"""\shref\s{0,8}=\s{0,8}(?:"([^"]{0,65536})"|'([^']{0,65536})'|([^\s"'>]{1,65536}))""", re.IGNORECASE)
_DATA_URI = re.compile(r"data:image/[a-z0-9.+-]{1,32}((?:;[a-z0-9=._-]{1,64}){0,4}),(.*)", re.IGNORECASE | re.DOTALL)
# An address in quotes or in a URL. Four numbers alone are more often a version than an address.
_ADDRESS = re.compile(
    r"""(?:(?<=//)|(?<=["'`]))(\d{1,3}(?:\.\d{1,3}){3}|\[[0-9A-Fa-f:]{4,45}\])(?=[:/"'`?#]|$)""")
_ICON_RANKS = {"icon": 0, "apple-touch-icon": 1, "apple-touch-icon-precomposed": 1, "mask-icon": 1}
MANIFEST_RANK = 2


def _first(match: re.Match[str] | None) -> str:
    return next((text for text in match.groups() if text is not None), "") if match else ""


def icon_links(page: Document) -> list[tuple[int, str]]:
    """Icons a page declares, as (rank, absolute URL or ``data:`` URI)."""
    from html import unescape

    if not page.is_html:
        return []
    base = _BASE.search(page.text)
    root = page.url
    if base is not None and (address := unescape(_first(_HREF.search(base.group())))):
        root = _join(page.url, address) or page.url
    found = []
    for tag in _LINK.findall(page.text):
        ranks = [_ICON_RANKS[token] for token in _first(_REL.search(tag)).lower().split() if token in _ICON_RANKS]
        address = unescape(_first(_HREF.search(tag))).strip()
        if ranks and address:
            found.append((min(ranks), address if address[:5].lower() == "data:" else _join(root, address)))
    return [(rank, address) for rank, address in dict.fromkeys(found) if address]


def manifest_icons(page: Document) -> list[tuple[int, str]]:
    """Icons of a web app manifest the scan received; their addresses are relative to the manifest."""
    from bundleInspector.core.text_decode import loads_json_text

    if '"icons"' not in page.text or page.text.lstrip()[:1] != "{":
        return []
    try:
        icons = loads_json_text(page.text).get("icons")
    except (ValueError, RecursionError, AttributeError):
        return []
    sources = [icon.get("src") for icon in icons if isinstance(icon, dict)] if isinstance(icons, list) else []
    joined = [_join(page.url, source) for source in sources[:MAX_ICONS] if isinstance(source, str) and source]
    return [(MANIFEST_RANK, address) for address in joined if address]


def _join(base: str, address: str) -> str:
    try:
        found = urljoin(base, address.strip())
        return found if urlsplit(found).scheme in {"http", "https"} and len(found) <= MAX_LINK_CHARS else ""
    except ValueError:
        return ""


def data_uri(address: str) -> tuple[bytes, str]:
    """The bytes of a ``data:`` URI, and its base64 text as written (empty for the other form)."""
    found = _DATA_URI.fullmatch(address)
    if found is None:
        return b"", ""
    if not found[1].lower().endswith(";base64"):
        return unquote_to_bytes(found[2]), ""
    text = unquote_to_bytes(found[2]).decode("latin-1")
    try:
        return base64.b64decode("".join(text.split()) + "=" * (-len("".join(text.split())) % 4), validate=True), text
    except (binascii.Error, ValueError):
        return b"", ""


def public_addresses(text: str) -> set[str]:
    """Addresses of the public internet that a text names."""
    found = set()
    for match in _ADDRESS.finditer(text):
        try:
            address = ipaddress.ip_address(match[1].strip("[]"))
        except ValueError:
            continue
        if address.is_global and not address.is_multicast:
            found.add(str(address))
            if len(found) >= MAX_ADDRESSES * 8:
                break
    return found


def hashed_names(paths: Iterable[str]) -> set[str]:
    """File names that carry a hash of the file."""
    names = {path.rpartition("/")[2] for path in paths}
    return {name[:128] for name in names if _HASHED_NAME.search(name)}


def cache_hit(headers: Mapping[str, str]) -> bool:
    """Whether a shared cache answered, and not the server behind it."""
    age = headers.get("age", "").strip()
    return (age.isdecimal() and int(age[:12]) > 0) or any(
        "hit" in headers.get(name, "").lower() for name in ("x-cache", "cf-cache-status", "cache-status"))


@dataclass
class Leads:
    """One origin. Lists are sorted, so that two orders of arrival leave the same state."""

    icons: list[tuple[int, str]] = field(default_factory=list)
    data_icon: bool = False  # a page holds its icon itself, and it was read without a request
    files: list[tuple[int, str]] = field(default_factory=list)  # rank, URL
    no_ranges: list[str] = field(default_factory=list)  # files whose server refuses ranges
    carrier: str = ""  # a page no shared cache stores
    first_page: str = ""  # its title, files and entity tag are what an origin is compared with
    title: str = ""
    assets: list[str] = field(default_factory=list)
    etag: str = ""
    missing: bool = False  # a "not found" page was received
    services: list[str] = field(default_factory=list)  # takeover services whose text a page had
    addresses: list[str] = field(default_factory=list)
    records: list[tuple[str, str]] = field(default_factory=list)  # source, address; from the domain's DNS

    def note_page(self, page: Document, status: int, headers: Mapping[str, str], groups: Iterable[str]) -> None:
        wanted = set(groups)
        if "icon" in wanted and (status < 400 or status == 404):
            self._note_icons(icon_links(page) or manifest_icons(page))
        if "waf" in wanted and status == 200 and page.is_html and not cache_hit(headers) and any(
                token in headers.get("cache-control", "").lower() for token in ("no-store", "private")):
            self.carrier = _shortest(self.carrier, _bare(page.url))
        if "origin" in wanted:
            self.note_addresses(public_addresses(page.text))
            url = _bare(page.url)
            if status == 200 and page.is_html and _shortest(self.first_page, url) == url:
                self.first_page = url
                self.title = clean_text(page.title[0].strip() if page.title else "")[0]
                own = [address for address in page.tags.get("asset_path", ()) if address]
                self.assets = sorted(hashed_names(own))[:MAX_ASSETS]
                self.etag = clean_text(headers.get("etag", ""))[0]
        if status == 404 and page.text:
            self.missing = True

    def _note_icons(self, icons: Iterable[tuple[int, str]]) -> None:
        found = set(icons)
        links = {link for link in found if link[1][:5].lower() != "data:"}
        self.data_icon = self.data_icon or links != found
        best = {address: rank for rank, address in sorted({*self.icons, *links}, reverse=True)}
        self.icons = sorted((rank, address) for address, rank in best.items())[:MAX_ICONS]

    def note_file(
        self, url: str, status: int, headers: Mapping[str, str], length: int | None, *, authenticated: bool,
    ) -> None:
        """A static file that a request for two ranges can be sent to. A probe carries no credentials,
        so a file that was received without them comes first."""
        address = _bare(url)
        if status != 200 or address != url or not STATIC_FILE.search(urlsplit(url).path) or len(url) > MAX_LINK_CHARS:
            return
        if headers.get("accept-ranges", "").strip().lower() == "none":
            self.no_ranges = sorted({*self.no_ranges, address})[:MAX_FILES * 4]
        if length is None and headers.get("content-length", "").strip().isdecimal() and "content-encoding" not in headers:
            length = int(headers["content-length"][:12])
        if length is not None and length >= MIN_FILE_BYTES:
            rank = (0 if {"etag", "last-modified"} <= set(headers) else 1) + (AUTHENTICATED_RANK if authenticated else 0)
            best = {found: known for known, found in sorted({*self.files, (rank, address)}, reverse=True)}
            self.files = sorted((known, found) for found, known in best.items())[:MAX_FILES]

    def note_services(self, identifiers: Iterable[str]) -> None:
        self.services = sorted({*self.services, *identifiers})[:MAX_SERVICES]

    def note_addresses(self, addresses: Iterable[str]) -> None:
        self.addresses = sorted({*self.addresses, *addresses})[:MAX_ADDRESSES]

    def note_records(self, records: Iterable[tuple[str, str]]) -> None:
        self.records = sorted({*self.records, *records})[:MAX_ADDRESSES]

    def ranged_file(self) -> tuple[str, bool] | None:
        """The file to ask for, and whether the scan received it without credentials."""
        return next(((url, rank < AUTHENTICATED_RANK) for rank, url in self.files if url not in self.no_ranges), None)

    def to_state(self) -> dict[str, Any]:
        state = {item.name: getattr(self, item.name) for item in fields(self)}
        return {**state, **{name: [list(pair) for pair in state[name]] for name in ("icons", "files", "records")}}


def _bare(url: str) -> str:
    """The URL without query and fragment: neither belongs into a request nobody asked for."""
    return url.partition("#")[0].partition("?")[0]


def _shortest(known: str, url: str) -> str:
    if len(url) > MAX_LINK_CHARS:
        return known
    return min(filter(None, (known, url)), key=lambda text: (len(text), text), default="")


def leads_from_state(value: object) -> Leads:
    """Leads of an untrusted checkpoint; anything unexpected is refused."""
    limits = {"no_ranges": MAX_FILES * 4, "assets": MAX_ASSETS, "services": MAX_SERVICES, "addresses": MAX_ADDRESSES}
    names = {item.name for item in fields(Leads)}
    if type(value) is not dict or set(value) != names:
        raise ValueError("invalid probe leads")
    texts = [value[name] for name in ("carrier", "first_page", "title", "etag")]
    for name, limit in limits.items():
        if type(value[name]) is not list or len(value[name]) > limit:
            raise ValueError("invalid probe leads")
        texts += value[name]
    links: dict[str, list[tuple[int, str]]] = {}
    for name, limit in (("icons", MAX_ICONS), ("files", MAX_FILES)):
        found = value[name]
        if type(found) is not list or len(found) > limit or any(
                type(link) is not list or len(link) != 2 or type(link[0]) is not int for link in found):
            raise ValueError("invalid probe leads")
        links[name] = [(link[0], link[1]) for link in found]
        texts += [link[1] for link in found]
    records = value["records"]
    if type(records) is not list or len(records) > MAX_ADDRESSES or any(
            type(record) is not list or len(record) != 2 for record in records):
        raise ValueError("invalid probe leads")
    texts += [text for record in records for text in record]
    if any(type(text) is not str or len(text) > MAX_LINK_CHARS for text in texts):
        raise ValueError("invalid probe leads")
    if type(value["missing"]) is not bool or type(value["data_icon"]) is not bool:
        raise ValueError("invalid probe leads")
    return Leads(**{**value, **links, "records": [tuple(record) for record in records]})


def takeover_marks(text: str, services: Sequence[Mapping[str, Any]]) -> list[str]:
    """Services whose "nobody owns this name" text is on a page."""
    return [
        service["id"] for service in services
        if service["how"] == "body" and service["markers"]
        and (all if service["all_markers"] else any)(marker in text for marker in service["markers"])
    ]
