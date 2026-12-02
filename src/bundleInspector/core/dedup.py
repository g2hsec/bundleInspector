"""
Deduplication cache.
"""

from __future__ import annotations

import hashlib
from collections import OrderedDict
from collections.abc import Iterable
from dataclasses import dataclass

# Byte-identical sources collected at several locations are analysed once (content dedup); every
# other location of the same bytes is an alias of the analysed representative. The producer of an
# AnalysisContext records the aliases under this metadata key so location-based context decisions
# (test / mock / fixture paths) can use the strongest alias instead of whichever location happened
# to be collected first (S-4).
SOURCE_ALIAS_URLS_METADATA_KEY = "source_alias_urls"
MAX_SOURCE_ALIAS_URLS = 4096
# Finding metadata that shows a reader every location of analysed-once content (FIX-C2): the
# strongest location (a non-test copy when one exists), the alias count and a bounded sorted sample.
STRONGEST_CONTENT_LOCATION_METADATA_KEY = "strongest_content_location"
CONTENT_ALIAS_URLS_METADATA_KEY = "content_alias_urls"
CONTENT_ALIAS_COUNT_METADATA_KEY = "content_alias_count"
MAX_CONTENT_ALIAS_SAMPLE = 8


def source_alias_urls(primary_url: str, location_urls: Iterable[object]) -> tuple[str, ...]:
    """Deterministic alias list of ``primary_url``: sorted, unique, bounded, primary excluded.

    ``location_urls`` is every location of the same content (for a collected asset, the URLs of
    its provenance records). Order-independent, so the result does not depend on collection order.
    """
    aliases = sorted(
        {
            url
            for url in location_urls
            if isinstance(url, str) and url and url != primary_url
        }
    )
    return tuple(aliases[:MAX_SOURCE_ALIAS_URLS])


@dataclass
class CacheEntry:
    """Cache entry."""

    key: str
    content_hash: str | None = None
    metadata: dict | None = None


class DedupCache:
    """
    Deduplication cache for URLs and content.

    Uses OrderedDict with maxsize to prevent unbounded memory growth.
    When full, the oldest entries are evicted (FIFO).
    """

    def __init__(self, max_urls: int = 100_000, max_hashes: int = 50_000):
        self._max_urls = max_urls
        self._max_hashes = max_hashes
        self._url_cache: OrderedDict[str, CacheEntry] = OrderedDict()
        self._hash_cache: OrderedDict[str, str] = OrderedDict()  # content_hash -> first_url

    def has_url(self, url: str) -> bool:
        """Check if URL has been seen."""
        normalized = self.canonical_url_identity(url)
        return normalized in self._url_cache

    def add_url(self, url: str, content_hash: str | None = None) -> bool:
        """
        Add URL to cache.

        Args:
            url: URL to add
            content_hash: Optional content hash

        Returns:
            True if new, False if duplicate
        """
        normalized = self.canonical_url_identity(url)

        if normalized in self._url_cache:
            return False

        entry = CacheEntry(key=normalized, content_hash=content_hash)
        self._url_cache[normalized] = entry

        # Evict oldest if over limit
        while len(self._url_cache) > self._max_urls:
            self._url_cache.popitem(last=False)

        if content_hash:
            if content_hash not in self._hash_cache:
                self._hash_cache[content_hash] = url

        return True

    def has_content(self, content_hash: str) -> bool:
        """Check if content hash has been seen."""
        return content_hash in self._hash_cache

    def get_url_for_hash(self, content_hash: str) -> str | None:
        """Get first URL for a content hash."""
        return self._hash_cache.get(content_hash)

    def add_content(self, content_hash: str, url: str) -> bool:
        """
        Add content hash to cache.

        Args:
            content_hash: Content hash
            url: URL of the content

        Returns:
            True if new, False if duplicate
        """
        if content_hash in self._hash_cache:
            return False

        self._hash_cache[content_hash] = url

        # Evict oldest if over limit
        while len(self._hash_cache) > self._max_hashes:
            self._hash_cache.popitem(last=False)

        return True

    def compute_hash(self, content: bytes) -> str:
        """Compute SHA-256 hash of content."""
        return hashlib.sha256(content).hexdigest()

    @staticmethod
    def canonical_url_identity(url: str) -> str:
        """Return the canonical identity used for URL deduplication."""
        from urllib.parse import urlparse, urlunparse

        parsed = urlparse(url)

        # Strip default ports (:80 for http, :443 for https)
        netloc = parsed.netloc.lower()
        scheme = parsed.scheme.lower()
        if scheme == "http" and netloc.endswith(":80"):
            netloc = netloc[:-3]
        elif scheme == "https" and netloc.endswith(":443"):
            netloc = netloc[:-4]

        # Strip trailing slashes from path
        path = parsed.path.rstrip("/")

        # Remove fragment, normalize scheme and host
        normalized = urlunparse(
            (
                scheme,
                netloc,
                path,
                parsed.params,
                parsed.query,
                "",  # No fragment
            )
        )

        return normalized

    @staticmethod
    def resource_url_identity(url: str) -> str:
        """Return HTTP request identity without collapsing distinct paths or queries."""
        from urllib.parse import urlsplit, urlunsplit

        parsed = urlsplit(url)
        scheme = parsed.scheme.lower()
        raw_netloc = parsed.netloc
        userinfo = ""
        host_port = raw_netloc
        if "@" in raw_netloc:
            raw_userinfo, host_port = raw_netloc.rsplit("@", 1)
            userinfo = f"{raw_userinfo}@"

        port_text = ""
        if host_port.startswith("["):
            closing = host_port.find("]")
            if closing >= 0:
                host = host_port[: closing + 1].lower()
                suffix = host_port[closing + 1 :]
                if suffix.startswith(":"):
                    port_text = suffix[1:]
                elif suffix:
                    host = host_port.lower()
            else:
                host = host_port.lower()
        else:
            host = host_port
            if ":" in host_port:
                possible_host, possible_port = host_port.rsplit(":", 1)
                if possible_port.isdecimal():
                    host = possible_host
                    port_text = possible_port
            host = host.lower()

        default_port = 80 if scheme == "http" else 443 if scheme == "https" else None
        keep_port = bool(port_text)
        if port_text and default_port is not None:
            try:
                keep_port = int(port_text, 10) != default_port
            except ValueError:
                keep_port = True
        normalized_netloc = f"{userinfo}{host}"
        if keep_port:
            normalized_netloc = f"{normalized_netloc}:{port_text}"

        path = parsed.path
        if scheme in {"http", "https"} and normalized_netloc and not path:
            path = "/"
        return urlunsplit(
            (
                scheme,
                normalized_netloc,
                path,
                parsed.query,
                "",
            )
        )

    @property
    def url_count(self) -> int:
        """Number of cached URLs."""
        return len(self._url_cache)

    @property
    def content_count(self) -> int:
        """Number of unique content hashes."""
        return len(self._hash_cache)

    def clear(self) -> None:
        """Clear the cache."""
        self._url_cache.clear()
        self._hash_cache.clear()
