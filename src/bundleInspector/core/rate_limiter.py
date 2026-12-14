"""
Rate limiting utilities for HTTP requests.

Provides rate limiting to prevent overwhelming target servers
and to comply with rate limit policies.
"""

from __future__ import annotations

import asyncio
import time
from collections import deque
from dataclasses import dataclass, field
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from types import TracebackType
from urllib.parse import urlparse


def http_retry_delay(status: int, retry_after: str | None, attempt: int, default: float) -> float:
    """Delay for a retryable response, including both HTTP Retry-After representations."""
    if status not in {429, 503}:
        return max(0.0, default)
    value = (retry_after or "").strip()
    if value.isascii() and value.isdigit():
        digits = value.lstrip("0")
        return 60.0 if len(digits) > 2 else min(60, int(digits or "0"))
    if value and len(value) <= 128:
        try:
            until = parsedate_to_datetime(value)
            if until.tzinfo is not None:
                return min(60, max(0, (until - datetime.now(timezone.utc)).total_seconds()))
        except (TypeError, ValueError, OverflowError):
            pass
    return float(min(60, 1 << min(6, max(0, attempt))))


@dataclass
class RateLimiter:
    """
    Token bucket rate limiter for HTTP requests.

    Ensures requests are spaced out by at least `interval` seconds
    and limits concurrent requests to `max_concurrent`.
    """

    interval: float = 1.0  # Minimum seconds between requests
    max_concurrent: int = 10  # Maximum concurrent requests
    per_domain: bool = True  # Apply limits per-domain

    # Internal state
    _semaphore: asyncio.Semaphore = field(init=False)
    _last_request_time: dict[str, float] = field(default_factory=dict)
    _lock: asyncio.Lock = field(default_factory=asyncio.Lock)

    def __post_init__(self) -> None:
        # max(1, ...): a negative max_concurrent (settable via config file) would raise
        # ValueError here and abort the whole scan at limiter construction.
        self._semaphore = asyncio.Semaphore(max(1, self.max_concurrent))

    def _get_domain(self, url: str) -> str:
        """Extract domain from URL, normalizing default ports. Never raises on a malformed
        URL -- urlparse raises on an unbalanced IPv6 bracket, and .port raises ValueError on
        an out-of-range port (e.g. :99999); an unhandled raise here runs OUTSIDE download_one's
        inner try and would silently drop the JS asset from the scan."""
        try:
            parsed = urlparse(url)
            hostname = (parsed.hostname or "").lower()
            port = parsed.port
        except (ValueError, TypeError):
            return url or ""
        if port and not (
            (parsed.scheme == "http" and port == 80)
            or (parsed.scheme == "https" and port == 443)
        ):
            return f"{hostname}:{port}"
        return hostname

    async def acquire(self, url: str = "", *, paced: bool = True) -> None:
        """
        Acquire rate limit permission for a URL.

        Blocks until it's safe to make the request.
        Note: This method only handles timing, not concurrency.
        Use acquire_slot() for concurrent limiting.
        ``paced=False`` (a first-party, in-scope request, F-05 §9) returns at once and leaves the
        spacing of every other request unchanged.
        """
        if not paced:
            return
        key = self._get_domain(url) if self.per_domain else "__global__"

        while True:
            async with self._lock:
                now = time.monotonic()
                last_time = self._last_request_time.get(key, 0)
                wait_time = max(0, self.interval - (now - last_time))

                if wait_time <= 0:
                    self._last_request_time[key] = time.monotonic()
                    return

            # Sleep OUTSIDE the lock so other domains aren't blocked
            await asyncio.sleep(wait_time)

    async def acquire_slot(self) -> None:
        """Acquire a concurrent slot (semaphore)."""
        await self._semaphore.acquire()

    def release_slot(self) -> None:
        """Release a concurrent slot (semaphore)."""
        self._semaphore.release()

    async def __aenter__(self) -> RateLimiter:
        """Context manager entry - acquires a slot."""
        await self.acquire_slot()
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc_val: BaseException | None,
        exc_tb: TracebackType | None,
    ) -> None:
        """Context manager exit - releases the slot."""
        self.release_slot()


@dataclass
class AdaptiveRateLimiter(RateLimiter):
    """
    Adaptive rate limiter that backs off on errors.

    Automatically increases delay when receiving rate limit errors (429)
    or server errors (5xx).
    """

    base_interval: float = 1.0
    max_interval: float = 60.0
    backoff_factor: float = 2.0
    recovery_factor: float = 0.9

    _error_counts: dict[str, int] = field(default_factory=dict)
    _current_intervals: dict[str, float] = field(default_factory=dict)

    def __post_init__(self) -> None:
        super().__post_init__()
        self.interval = self.base_interval

    def _get_interval(self, key: str) -> float:
        """Get current interval for a domain."""
        return self._current_intervals.get(key, self.base_interval)

    async def acquire(self, url: str = "", *, paced: bool = True) -> None:
        """Acquire with adaptive interval (timing only, no concurrency control).

        ``paced=False`` returns at once (F-05 §9); the request still reports its outcome through
        ``record_success`` / ``record_error``.
        """
        if not paced:
            return
        key = self._get_domain(url) if self.per_domain else "__global__"

        while True:
            async with self._lock:
                now = time.monotonic()
                last_time = self._last_request_time.get(key, 0)
                current_interval = self._get_interval(key)
                wait_time = max(0, current_interval - (now - last_time))

                if wait_time <= 0:
                    self._last_request_time[key] = time.monotonic()
                    return

            # Sleep OUTSIDE the lock so other domains aren't blocked
            await asyncio.sleep(wait_time)

    async def record_success(self, url: str) -> None:
        """Record successful request - gradually reduce interval."""
        key = self._get_domain(url) if self.per_domain else "__global__"

        async with self._lock:
            current = self._current_intervals.get(key, self.base_interval)
            new_interval = max(
                self.base_interval,
                current * self.recovery_factor
            )
            self._current_intervals[key] = new_interval
            self._error_counts[key] = 0

    async def record_error(self, url: str, status_code: int = 0) -> None:
        """
        Record failed request - increase interval on rate limit/server errors.

        Args:
            url: Request URL
            status_code: HTTP status code (429 for rate limit, 5xx for server error)
        """
        key = self._get_domain(url) if self.per_domain else "__global__"

        async with self._lock:
            # Only back off on rate limits (429) or server errors (5xx)
            if status_code == 429 or (500 <= status_code < 600):
                self._error_counts[key] = self._error_counts.get(key, 0) + 1
                current = self._current_intervals.get(key, self.base_interval)
                new_interval = min(
                    self.max_interval,
                    (current if current > 0 else 0.5) * self.backoff_factor,
                )
                self._current_intervals[key] = new_interval


@dataclass
class SlidingWindowRateLimiter:
    """
    Sliding window rate limiter.

    Limits requests to `max_requests` within a `window_seconds` period.
    """

    max_requests: int = 10
    window_seconds: float = 1.0
    per_domain: bool = True

    _request_times: dict[str, deque[float]] = field(default_factory=dict)
    _lock: asyncio.Lock = field(default_factory=asyncio.Lock)

    def __post_init__(self) -> None:
        if self.max_requests < 1:
            raise ValueError("max_requests must be at least 1")

    def _get_domain(self, url: str) -> str:
        """Extract domain from URL, normalizing default ports. Never raises on a malformed
        URL (unbalanced bracket / out-of-range port) -- an unhandled raise here drops the
        JS asset from the scan."""
        try:
            parsed = urlparse(url)
            hostname = (parsed.hostname or "").lower()
            port = parsed.port
        except (ValueError, TypeError):
            return url or ""
        if port and not (
            (parsed.scheme == "http" and port == 80)
            or (parsed.scheme == "https" and port == 443)
        ):
            return f"{hostname}:{port}"
        return hostname

    async def acquire(self, url: str = "", *, paced: bool = True) -> None:
        """Acquire permission to make a request (``paced=False`` returns at once, F-05 §9)."""
        if not paced:
            return
        key = self._get_domain(url) if self.per_domain else "__global__"

        while True:
            async with self._lock:
                now = time.monotonic()

                # Initialize deque for this domain
                if key not in self._request_times:
                    self._request_times[key] = deque()

                times = self._request_times[key]

                # Remove old timestamps outside the window
                cutoff = now - self.window_seconds
                while times and times[0] < cutoff:
                    times.popleft()

                # If under the limit, record and return
                if len(times) < self.max_requests:
                    times.append(now)
                    return

                # Calculate wait time before releasing lock
                wait_time = times[0] + self.window_seconds - now

            # Sleep OUTSIDE the lock so other domains aren't blocked
            if wait_time > 0:
                await asyncio.sleep(wait_time)

    # Rate limiting is performed by acquire(); these context-manager hooks exist only for
    # interface symmetry with RateLimiter and intentionally perform NO acquisition (callers that
    # want limiting must await acquire()). Do not add acquisition here -- it would change timing.
    async def __aenter__(self) -> SlidingWindowRateLimiter:
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc_val: BaseException | None,
        exc_tb: TracebackType | None,
    ) -> None:
        return None
