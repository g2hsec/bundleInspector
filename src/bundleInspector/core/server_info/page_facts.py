"""One document as text: title, selected tags and attributes, JSON keys and a template hash."""

from __future__ import annotations

import hashlib
import re
from collections.abc import Collection, Mapping
from dataclasses import dataclass, field
from functools import cached_property
from urllib.parse import urljoin, urlsplit

from bundleInspector.core.text_decode import loads_json_text, usv_text
from bundleInspector.core.web_encoding import decode_web_document

MAX_BODY_BYTES = 65536
MAX_TAGS = 4000
MAX_ATTRIBUTES = 64
KEY_SEPARATOR = "\x00"
_TITLE = re.compile(r"<title[^>]{0,200}>([^<]{0,512})</title", re.ASCII | re.IGNORECASE)
_TAG = re.compile(r"<([A-Za-z][A-Za-z0-9:-]{0,40})")
_ATTRIBUTE = re.compile(
    r"""[\s/]{0,64}([^\s"'<>/=]{1,128})(?:\s{0,64}=\s{0,64}(?:"([^"]{0,4096})"|'([^']{0,4096})'|([^\s"'<>`]{1,2048})))?""")
_RAW_END = re.compile(r"</(?:script|style)", re.ASCII | re.IGNORECASE)
_CHARSET = re.compile(r"charset\s{0,8}=\s{0,8}[\"']?([\w.:-]{1,40})", re.ASCII | re.IGNORECASE)
# nginx appends these to its error pages for some browsers only.
_PADDING = re.compile(r"(?:<!-- a padding to disable MSIE and Chrome friendly error page -->\r?\n){1,12}")
_VOLATILE = re.compile(r"[0-9a-f]{8,64}|\d{1,32}", re.ASCII | re.IGNORECASE)


def _attributes(text: str, position: int) -> tuple[list[tuple[str, str]], int]:
    found: list[tuple[str, str]] = []
    while len(found) < MAX_ATTRIBUTES:
        match = _ATTRIBUTE.match(text, position)
        if match is None:
            break
        found.append((match[1].lower(), next((item for item in match.groups()[1:] if item is not None), "")))
        position = match.end()
    return found, position


@dataclass
class Document:
    """The start of a body, decoded once and searched by several signatures."""

    text: str
    url: str
    is_html: bool
    names: Mapping[str, Collection[str]] = field(default_factory=dict)

    @cached_property
    def title(self) -> list[str]:
        found = _TITLE.search(self.text) if self.is_html else None
        return [found[1]] if found else []

    @cached_property
    def tags(self) -> dict[str, list[str]]:
        """Values per catalogue field: ``html_meta:<name>``, ``html_attr:<name>``, ``asset_path``."""
        found: dict[str, list[str]] = {}
        if not self.is_html:
            return found
        metas, wanted = self.names.get("html_meta", ()), self.names.get("html_attr", ())
        position = 0
        for _ in range(MAX_TAGS):
            tag = _TAG.search(self.text, position)
            if tag is None:
                break
            attributes, position = _attributes(self.text, tag.end())
            name, values = tag[1].lower(), dict(reversed(attributes))
            for key, value in attributes:
                if key in wanted:
                    found.setdefault(f"html_attr:{key}", []).append(f'{key}="{value}"')
            if name == "meta":
                label = (values.get("name") or values.get("property") or values.get("http-equiv") or "").lower()
                if label in metas:
                    found.setdefault(f"html_meta:{label}", []).append(values.get("content", ""))
            source = values.get("src") if name in {"script", "img", "iframe"} else (
                values.get("href") if name == "link" else None)
            if source and not source.startswith("data:"):
                found.setdefault("asset_path", []).append(self._address(source))
            if name in {"script", "style"}:
                end = _RAW_END.search(self.text, position)
                position = end.start() if end else len(self.text)
        return {name: list(dict.fromkeys(values)) for name, values in found.items()}

    def _address(self, source: str) -> str:
        try:
            parts = urlsplit(urljoin(self.url, source.strip()))
        except ValueError:
            return ""
        return f"{parts.scheme}://{parts.netloc.rpartition('@')[2]}{parts.path}"

    @cached_property
    def json_keys(self) -> list[str]:
        """The names of the outermost object in the order they were sent."""
        if self.text.lstrip()[:1] != "{":
            return []
        try:
            pairs = loads_json_text(self.text, object_pairs_hook=lambda items: items)
        except (ValueError, RecursionError):
            return []
        return [KEY_SEPARATOR.join(str(key) for key, _ in pairs)] if isinstance(pairs, list) else []

    @cached_property
    def template(self) -> str:
        """A hash of the page without what changes per request."""
        text = _PADDING.sub("", self.text)
        parts = urlsplit(self.url)
        for part in (parts.path, parts.netloc):
            if len(part) > 1:
                text = text.replace(part, "<x>")
        return hashlib.sha256(_VOLATILE.sub("<n>", text).lower().encode("utf-8", "replace")).hexdigest()[:16]


def read_document(prefix: bytes, content_type: str, url: str, names: Mapping[str, Collection[str]]) -> Document:
    found = _CHARSET.search(content_type)
    text = usv_text(decode_web_document(prefix[:MAX_BODY_BYTES], found[1] if found else None))
    start = text.lstrip()[:64].lower()
    media = content_type.partition(";")[0].strip().lower()
    is_html = start.startswith("<") and not start.startswith("<?xml") or media in {"text/html", "application/xhtml+xml"}
    return Document(text, url, is_html, names)
