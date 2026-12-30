"""Every probe group that is asked per origin, by name."""

from __future__ import annotations

from collections.abc import Awaitable, Callable, Mapping
from typing import TYPE_CHECKING

from bundleInspector.core.server_info.probes import (
    graphql_engine,
    http2,
    http_basic,
    raw_http,
    tls_probe,
    waf_test,
)

if TYPE_CHECKING:
    from bundleInspector.core.server_info.probes.plan import OriginProbe

# A group returns whether anything answered it at all.
GROUPS: Mapping[str, Callable[[OriginProbe], Awaitable[bool]]] = {
    "icon": http_basic.icon, "notfound": http_basic.notfound, "range": http_basic.ranges, "tls": tls_probe.greeting,
    "methods": raw_http.methods, "rawhttp": raw_http.versions, "h2": http2.greeting,
    "tls_anomaly": tls_probe.anomalies, "confirm": http_basic.confirm, "graphql": graphql_engine.engine,
    "waf": waf_test.differential,
}
