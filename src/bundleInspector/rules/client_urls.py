"""How HTTP clients combine their defaults with a request: base URLs, on text, and header groups.

ofetch joins its `baseURL` with ufo's `withBase`; ky joins `prefixUrl` (ky 1), `prefix` and
`baseUrl` (ky 2). The request-site inventory (`rules.request_sites`) applies these joins to
projected text, and the request reconstruction (`rules.request_reconstruction`) applies them to a
URL template. In both, an unresolved part of a text starts with `${dynamic}`.

axios joins `baseURL` with every target that is not absolute (`buildFullPath`), one `/` between
them, and sends the members of two header groups with the other headers (checked against axios
0.27.2, 1.6.0 and 1.13.2).

The module imports nothing from the package, so both of its users can import it.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any
from urllib.parse import urljoin

# The start of an unresolved part of a text.
DYNAMIC_TEXT = "${dynamic}"
# ufo `hasProtocol` without options: two or more scheme characters and a colon.
_UFO_PROTOCOL = re.compile(r"^[\s\w\x00+.-]{2,}:")
_ABSOLUTE_HTTP = re.compile(r"^https?://[^/?#\\]", re.IGNORECASE)

# axios `isAbsoluteURL`.
_AXIOS_ABSOLUTE = re.compile(r"^(?:[a-z][a-z\d+\-.]*:)?//", re.IGNORECASE)
# Members of an axios `headers` object that hold the headers of every request (`common`) or of one
# method's requests. axios sends the headers of the groups that apply, never a group's name.
AXIOS_HEADER_GROUPS = frozenset({"common", "delete", "get", "head", "post", "put", "patch"})


@dataclass(frozen=True)
class AxiosBase:
    """What a file says about the base URL axios joins one request's target with."""

    # The base as text, `${...}` for each part that is not known; "" when none of it is known.
    text: str = ""
    # The expression that gives it, when it is one expression.
    node: Any = None
    # Whether a base URL applies, or may apply, whose text is not fixed.
    unresolved: bool = False
    # What gives it: `create`, `assigned` or `call` (`rules.request_sites.RequestSite.base_origin`).
    origin: str = ""


def axios_joins_base(target: str) -> bool:
    """Whether axios puts its `baseURL` before this target; False when its start is not known."""
    return bool(target) and not target.startswith("${") and not _AXIOS_ABSOLUTE.match(target)


def ufo_has_protocol(text: str) -> bool:
    """ufo `hasProtocol(text)`: a target that `withBase` keeps whatever the base is."""
    return bool(_UFO_PROTOCOL.match(text))


def ufo_join_url(base: str, segment: str) -> str:
    """ufo `joinURL(base, segment)`: one `/` between them, a leading `./` or `/` dropped."""
    if not segment or segment == "/":
        return base
    if not base:
        return segment
    stripped = segment[2:] if segment.startswith("./") else segment[1:] if segment.startswith("/") else segment
    return (base if base.endswith("/") else base + "/") + stripped


def ufo_with_base(path: str, base: str) -> tuple[str, str] | None:
    """ufo `withBase(path, base)`, which ofetch applies to its `baseURL`, and the base it applied.

    The path is kept when the base is empty or `/`, when the path has a scheme, and when it
    already starts with the base followed by its end, `/` or `?`. A path that starts with the base
    followed by another character is None: current ufo joins it, older ufo kept it. A base with an
    unresolved part is never taken as a prefix of the path.
    """
    if not base or base == "/" or _UFO_PROTOCOL.match(path):
        return path, ""
    trimmed = (base[:-1] if base.endswith("/") else base) or "/"
    if DYNAMIC_TEXT not in trimmed and path.startswith(trimmed):
        if path[len(trimmed):len(trimmed) + 1] in ("", "/", "?"):
            return path, ""
        return None
    return ufo_join_url(trimmed, path), trimmed


def ky_join_text(
    path: str, prefix_url: str | None, prefix: str | None, base_url: str | None, *, exact: bool,
) -> tuple[str, str] | None:
    """ky's base options joined with a target, and the base text applied; None when ky refuses
    the pair or its versions resolve it differently.

    ky 1 throws on a target that starts with `/` under `prefixUrl` and ignores the ky 2 options;
    ky 2 throws on `prefixUrl`. `prefix` joins with one `/`, then `baseUrl` resolves the result as
    a URL. That needs a `baseUrl` that is known absolute HTTP text (``exact``: it and `prefix` rely
    on nothing) and a joined target that does not start with an unresolved part.
    """
    if prefix_url is not None:
        if prefix is not None or base_url is not None:
            return None
        if not prefix_url:
            return path, ""
        if path.startswith("/"):
            return None
        return (prefix_url if prefix_url.endswith("/") else prefix_url + "/") + path, prefix_url
    joined, applied = path, ""
    if prefix:
        joined, applied = prefix.rstrip("/") + "/" + path.lstrip("/"), prefix
    if base_url is not None:
        if (
            not exact or DYNAMIC_TEXT in base_url or not _ABSOLUTE_HTTP.match(base_url)
            or joined.startswith(DYNAMIC_TEXT) or "\\" in joined
        ):
            return None
        joined, applied = urljoin(base_url, joined), base_url
    return joined, applied
