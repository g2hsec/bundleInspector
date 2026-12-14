"""How HTTP clients join a base option with a request's target, on text.

ofetch joins its `baseURL` with ufo's `withBase`; ky joins `prefixUrl` (ky 1), `prefix` and
`baseUrl` (ky 2). The request-site inventory (`rules.request_sites`) applies these joins to
projected text, and the request reconstruction (`rules.request_reconstruction`) applies them to a
URL template. In both, an unresolved part of a text starts with `${dynamic}`.

The module imports nothing from the package, so both of its users can import it.
"""

from __future__ import annotations

import re
from urllib.parse import urljoin

# The start of an unresolved part of a text.
DYNAMIC_TEXT = "${dynamic}"
# ufo `hasProtocol` without options: two or more scheme characters and a colon.
_UFO_PROTOCOL = re.compile(r"^[\s\w\x00+.-]{2,}:")
_ABSOLUTE_HTTP = re.compile(r"^https?://[^/?#\\]", re.IGNORECASE)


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
