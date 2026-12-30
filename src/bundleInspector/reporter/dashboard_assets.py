"""Inlines the hand-authored dashboard CSS/JS into single strings at report time.

There is NO JavaScript build toolchain: this module concatenates the static asset files shipped under
``dashboard/assets`` (in a fixed manifest order) and applies a breakout-safe transform to the JS, so
the reporter can embed exactly one inline ``<style>`` and one inline ``<script>``.
"""

from __future__ import annotations

import re
from functools import lru_cache
from importlib.resources import files

# Fixed load order (dependency order). Extend these manifests as modules are added in later streams.
_CSS_MANIFEST: tuple[str, ...] = ("base.css",)
_JS_MANIFEST: tuple[str, ...] = (
    "format.js",  # BI.fmt (loaded first - everything else uses it)
    "i18n.js",  # BI.i18n (runtime locale, catalogs, Intl, persistence)
    "charts.js",  # BI.charts
    "components.js",  # BI.ui
    "request.js",  # BI.request (reconstructed requests, base URLs, decoded sources)
    "vtable.js",  # BI.vtable (virtualized table)
    "facets.js",  # BI.facets (bitset engine + facet bar)
    "drawer.js",  # BI.drawer (drill-down)
    "server.js",  # BI.server (server information panel)
    "flow.js",  # BI.flow (API-map tree + taint flow diagram)
    "graph.js",  # BI.graph (Canvas correlation node graph)
    "app.js",  # composition root (loaded last)
)

# Matches a literal "</script" (any case) so it can be neutralized inside the inlined JS.
_SCRIPT_CLOSE_RE = re.compile(r"</(script)", re.IGNORECASE)


def _read_asset(kind: str, name: str) -> str:
    resource = files("bundleInspector.reporter.dashboard") / "assets" / kind / name
    return resource.read_text(encoding="utf-8")


def _make_breakout_safe(js: str) -> str:
    """Neutralize any literal ``</script`` / ``<!--`` inside the inlined JS so it cannot break out of
    the wrapping ``<script>`` element. ``<\\/script`` is semantically identical inside JS strings and
    a syntax error outside them, so the transform is always safe."""
    js = _SCRIPT_CLOSE_RE.sub(r"<\\/\1", js)
    return js.replace("<!--", "<\\!--")


@lru_cache(maxsize=2)
def load_dashboard_assets(*, include_graph: bool = True) -> tuple[str, str]:
    """Return the inline assets, optionally omitting the graph engine for edge-free reports."""
    css = "\n".join(_read_asset("css", name) for name in _CSS_MANIFEST)
    manifest = (
        _JS_MANIFEST
        if include_graph
        else tuple(name for name in _JS_MANIFEST if name != "graph.js")
    )
    js = "\n".join(_read_asset("js", name) for name in manifest)
    return css, _make_breakout_safe(js)
