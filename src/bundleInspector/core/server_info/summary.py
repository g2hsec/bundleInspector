"""Short English texts of the server information: console summary and SARIF properties."""

from __future__ import annotations

from collections.abc import Iterable, Sequence
from typing import TYPE_CHECKING, Any

from bundleInspector.core.runtime_observation import canonical_origin_identity

if TYPE_CHECKING:
    from bundleInspector.storage.models import (
        ServerHost,
        ServerInfoReport,
        ServerProduct,
        ServerVersion,
    )

# The way a request takes; what runs in the browser is not part of it.
PATH_LAYERS = ("edge", "front", "origin", "app")
_CATEGORIES = {
    "cdn": "CDN", "waf": "WAF", "api_gateway": "API gateway", "paas": "hosting platform", "cms": "CMS",
    "graphql_engine": "GraphQL engine", "os": "operating system", "app_server": "application server",
}


def level_text(level: str) -> str:
    return "strong evidence" if level == "confirmed" else level


def version_text(version: ServerVersion | None) -> str:
    """``1.24.0``, ``4.0+``, ``before 8.5.3``, ``4.0 to before 5.2``, or nothing."""
    if version is None:
        return ""
    if version.text:
        return version.text
    if version.minimum and version.maximum_exclusive:
        return f"{version.minimum} to before {version.maximum_exclusive}"
    return f"{version.minimum}+" if version.minimum else (
        f"before {version.maximum_exclusive}" if version.maximum_exclusive else "")


def product_text(product: ServerProduct) -> str:
    category = product.categories[0]
    name = " ".join(filter(None, (product.name, version_text(product.version))))
    return f"{name} ({_CATEGORIES.get(category, category.replace('_', ' '))}, {level_text(product.level)})"


def _first_host(info: ServerInfoReport, seed_urls: Iterable[str]) -> ServerHost | None:
    known = [host for host in info.hosts if host.products]
    for seed in seed_urls:
        origin = canonical_origin_identity(seed)
        for host in known:
            if host.origin == origin:
                return host
    return max(known, key=lambda host: (len(host.products), host.origin), default=None)


def probe_line(info: ServerInfoReport) -> str:
    """How many extra requests each probe group sent."""
    sent = dict.fromkeys(info.probes, 0)
    for host in info.hosts:
        for record in host.probes:
            sent[record.group] = sent.get(record.group, 0) + record.requests
    if "dns" in sent:
        sent["dns"] = info.counts.probe_requests - sum(sent.values())  # counted for the scan, not for a host
    return f"Server probes: {info.counts.probe_requests} requests ({', '.join(f'{group} {count}' for group, count in sent.items())})"


def server_line(info: ServerInfoReport, seed_urls: Sequence[str] = ()) -> str:
    """One line: the best product of every layer a request passes, for the first scanned host."""
    host = _first_host(info, seed_urls)
    if host is None:
        text = f"not identified ({info.counts.responses} responses seen)"
    else:
        best = [next((product for product in host.products if product.layer == layer), None) for layer in PATH_LAYERS]
        shown = [product_text(product) for product in best if product is not None]
        text = " -> ".join(shown or [product_text(host.products[0])])
        others = sum(1 for other in info.hosts if other.products) - 1
        if others:
            text += f"   [+{others} host{'s' if others > 1 else ''}]"
    return text + ("   (collected only in part)" if info.state == "partial" else "")


def server_rows(info: ServerInfoReport) -> Iterable[tuple[str, str, str, str]]:
    """Host, layer, product and the evidence for it, for the detailed console output."""
    for host in info.hosts:
        evidence = {entry.id: entry for entry in host.evidence}
        for product in host.products:
            reasons = [evidence[name] for name in product.evidence_ids if name in evidence]
            yield (
                host.origin, product.layer, product_text(product),
                "; ".join(f"{entry.field} {entry.value}".strip() for entry in reasons[:3])
                + (f"; +{len(reasons) - 3}" if len(reasons) > 3 else ""),
            )


def sarif_server_info(info: ServerInfoReport) -> dict[str, Any]:
    """Products and levels per host. It is a property of the run, never a result."""
    return {
        "state": info.state,
        "hosts": [{
            "origin": host.origin,
            "products": [{
                "id": product.product_id, "name": product.name, "layer": product.layer, "level": product.level,
                **({"version": version_text(product.version)} if product.version is not None else {}),
            } for product in host.products],
        } for host in info.hosts],
    }
