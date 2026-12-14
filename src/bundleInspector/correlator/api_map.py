"""
API map reconstruction.

Reconstructs full API structure from discovered endpoints,
building a tree of routes with methods, parameters, and domains.

Only replayable HTTP request evidence (``api_endpoint``) enters the route tree. Syntax-only request
sites (``request_site_candidate``: request-shaped calls whose implementation or execution is
unverified) are listed in a separate "unverified request sites" section with their expected method
and URL shape; they are never merged into the replayable route tree.

A multi-target report (one whose ``targets`` are recorded) does not collapse every site's
root-relative endpoints into one ``(relative)`` bucket: each is placed under the host of the site that
requested it (see :func:`target_endpoint_urls`). Single-target and legacy reports keep the bucket.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterator, Mapping
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any
from urllib.parse import parse_qs

from bundleInspector.core.finding_semantics import is_replayable_http_finding
from bundleInspector.core.url_utils import safe_urlparse as urlparse
from bundleInspector.storage.models import Category, Finding, Report

if TYPE_CHECKING:
    from bundleInspector.reporter.journal_command import JournalCommandReport

# Endpoint evidence lane B: request-shaped syntax whose implementation/execution is unverified.
UNVERIFIED_REQUEST_SITE_VALUE_TYPES: frozenset[str] = frozenset({"request_site_candidate"})
UNVERIFIED_SECTION_TITLE = "UNVERIFIED REQUEST SITES"
UNVERIFIED_SECTION_NOTE = (
    "syntax-only request sites; implementation and execution are unverified, so they are not "
    "replayable API routes"
)
_UNKNOWN_METHOD = "UNKNOWN"
RELATIVE_DOMAIN = "(relative)"
_HTTP_SCHEMES = frozenset({"http", "https"})
_ABSOLUTE_PREFIXES = ("http://", "https://", "ws://", "wss://", "//")
# F-02 §4.3: a synthesized base candidate is low confidence and never shown as confirmed, so it does
# not decide which site an endpoint belongs to.
_UNPLACED_BASES = frozenset({"base_candidate"})


def report_target_origins(report: object) -> dict[str, str]:
    """Map each recorded target id to its origin; empty for a single-target or legacy report."""
    return {target.id: target.origin for target in getattr(report, "targets", None) or ()}


def _http_origin(value: object) -> str | None:
    """Return the credential-free ``scheme://host[:port]`` of an absolute http(s) URL."""
    if not isinstance(value, str):
        return None
    parsed = urlparse(value.strip())
    scheme = parsed.scheme.lower()
    netloc = parsed.netloc.rpartition("@")[2].lower()
    if scheme not in _HTTP_SCHEMES or not netloc:
        return None
    return f"{scheme}://{netloc}"


def _resolved_absolute_urls(metadata: Mapping[str, Any]) -> Iterator[Mapping[str, Any]]:
    """Yield the absolute URLs F-02/F-03 resolved for a finding (`AbsoluteUrl` items)."""
    reconstruction = metadata.get("request_reconstruction")
    models = (
        reconstruction.get("url") if isinstance(reconstruction, Mapping) else None,
        metadata.get("url_resolution"),
    )
    for model in models:
        items = model.get("absolute") if isinstance(model, Mapping) else None
        if isinstance(items, list):
            yield from (item for item in items if isinstance(item, Mapping))


def target_endpoint_urls(
    finding: Finding, value: str, target_origins: Mapping[str, str]
) -> list[tuple[str, tuple[str, ...]]]:
    """Place a relative endpoint of a multi-target report under the site(s) that requested it (G10).

    Returns ``(absolute URL, target ids)`` pairs in first-seen order, or ``[]`` when the endpoint is
    already absolute, the report records no targets, or nothing attributes it to a site. In order:

    1. the absolute URLs request reconstruction (`request_reconstruction.url.absolute`) or document
       URL resolution (`url_resolution.absolute`) recorded, each under its own ``target_ids``;
    2. otherwise, for a root- or path-relative value, the page origin each attributed target loaded
       it from (`target_contexts[*].load_context`, then ``initiator``), falling back to the
       target's own origin; a finding attributed to one target may name its page in the legacy
       ``load_context``/``initiator`` fields.

    A value that starts with an unresolved expression (``${base}/x``) has an unknown base, which may
    itself be another host, so only a recorded absolute URL places it.
    """
    if not target_origins or value.startswith(_ABSOLUTE_PREFIXES):
        return []
    metadata = finding.metadata if isinstance(finding.metadata, dict) else {}
    own = tuple(tid for tid in finding.target_ids if tid in target_origins)
    placements: dict[str, list[str]] = {}

    def place(url: str, target_ids: tuple[str, ...]) -> None:
        bucket = placements.setdefault(url, [])
        bucket.extend(tid for tid in target_ids if tid not in bucket)

    for item in _resolved_absolute_urls(metadata):
        url = item.get("url")
        if item.get("basis") in _UNPLACED_BASES or not isinstance(url, str):
            continue
        if _http_origin(url) is None:
            continue
        listed = item.get("target_ids")
        ids = tuple(
            tid for tid in (listed if isinstance(listed, list) else ())
            if isinstance(tid, str) and tid in target_origins
        )
        place(url.strip(), ids or own)
    if not placements and not value.startswith(("${", "{")):
        path = value if value.startswith("/") else f"/{value}"
        contexts = metadata.get("target_contexts")
        for context in contexts if isinstance(contexts, list) else ():
            tid = context.get("target_id") if isinstance(context, Mapping) else None
            if not isinstance(tid, str) or tid not in target_origins:
                continue
            origin = (
                _http_origin(context.get("load_context"))
                or _http_origin(context.get("initiator"))
                or _http_origin(target_origins[tid])
            )
            if origin is not None:
                place(origin + path, (tid,))
        if not placements:
            page = (
                _http_origin(metadata.get("load_context")) or _http_origin(metadata.get("initiator"))
                if len(own) == 1
                else None
            )
            for tid in own:
                origin = page or _http_origin(target_origins[tid])
                if origin is not None:
                    place(origin + path, (tid,))
    return [(url, tuple(sorted(ids))) for url, ids in placements.items()]


def _domain_base(domain: str) -> str:
    return f"https://{domain}" if domain != RELATIVE_DOMAIN else ""


@dataclass(frozen=True)
class EndpointLocation:
    """Where one endpoint finding sits in the route tree."""

    domain: str
    base_url: str
    path: str
    query: str
    target_ids: tuple[str, ...] = ()


def is_unverified_request_site(finding: Finding) -> bool:
    """Return whether a finding is a syntax-only (unverified) request site."""
    return (
        finding.category == Category.ENDPOINT
        and finding.value_type in UNVERIFIED_REQUEST_SITE_VALUE_TYPES
    )


@dataclass
class APIParameter:
    """An API parameter."""

    name: str
    location: str  # path, query, header, body
    example: str = ""


@dataclass
class APIRoute:
    """A single API route."""

    path: str
    methods: set[str] = field(default_factory=set)
    parameters: list[APIParameter] = field(default_factory=list)
    sources: list[str] = field(default_factory=list)  # file URLs
    children: dict[str, APIRoute] = field(default_factory=dict)
    finding_count: int = 0
    finding_indexes: list[int] = field(default_factory=list)
    # Sites (multi-target reports only) whose findings reached this route.
    target_ids: set[str] = field(default_factory=set)

    def add_method(self, method: str) -> None:
        self.methods.add(method.upper())

    def to_dict(self, *, include_finding_indexes: bool = False) -> dict[str, Any]:
        result: dict[str, Any] = {}
        if self.methods:
            result["methods"] = sorted(self.methods)
        if include_finding_indexes and self.finding_indexes:
            result["finding_indexes"] = sorted(set(self.finding_indexes))
        if include_finding_indexes and self.target_ids:
            result["target_ids"] = sorted(self.target_ids)
        if self.parameters:
            result["parameters"] = [
                {"name": p.name, "in": p.location, **({"example": p.example} if p.example else {})}
                for p in self.parameters
            ]
        if self.sources:
            result["sources"] = sorted(set(self.sources))[:5]
        if self.children:
            result["children"] = {
                key: route.to_dict(include_finding_indexes=include_finding_indexes)
                for key, route in sorted(self.children.items())
            }
        return result


@dataclass
class APIDomain:
    """API endpoints grouped by domain."""

    domain: str
    base_url: str = ""
    routes: dict[str, APIRoute] = field(default_factory=dict)
    total_endpoints: int = 0

    def to_dict(self, *, include_finding_indexes: bool = False) -> dict[str, Any]:
        return {
            "domain": self.domain,
            "base_url": self.base_url,
            "total_endpoints": self.total_endpoints,
            "routes": {
                key: route.to_dict(include_finding_indexes=include_finding_indexes)
                for key, route in sorted(self.routes.items())
            },
        }


@dataclass(frozen=True)
class UnverifiedRequestSite:
    """One syntax-only request site, kept apart from the replayable route tree."""

    method: str
    url: str
    request_family: str
    source: str
    line: int
    finding_index: int

    def sort_key(self) -> tuple[str, str, str, int, str]:
        return (self.url, self.method, self.source, self.line, self.request_family)

    def to_dict(self, *, include_finding_index: bool = False) -> dict[str, Any]:
        result: dict[str, Any] = {
            "method": self.method,
            "url": self.url,
            "request_family": self.request_family,
            "source": self.source,
            "line": self.line,
        }
        if include_finding_index:
            result["finding_index"] = self.finding_index
        return result


class APIMapBuilder:
    """
    Build API map from endpoint findings.

    Reconstructs the API structure as a tree:
    domain → path segments → methods/parameters
    """

    def __init__(self, *, include_finding_indexes: bool = False) -> None:
        self.domains: dict[str, APIDomain] = {}
        self.unverified_request_sites: list[UnverifiedRequestSite] = []
        self.include_finding_indexes = include_finding_indexes
        self.target_origins: dict[str, str] = {}

    def bind_targets(self, report: object) -> None:
        """Adopt a report's recorded targets; none keeps single-site placement."""
        self.target_origins = report_target_origins(report)

    def build(self, report: Report | JournalCommandReport) -> dict[str, APIDomain]:
        """Build API map from report findings.

        Returns the replayable route tree. Unverified request sites are collected separately in
        :attr:`unverified_request_sites`.
        """
        self.domains.clear()
        self.bind_targets(report)
        unverified: dict[tuple[str, str, str, int, str], UnverifiedRequestSite] = {}
        for finding_index, finding in enumerate(report.findings):
            if is_replayable_http_finding(finding):
                self._process_finding(finding, finding_index)
            elif is_unverified_request_site(finding):
                site = self._unverified_site(finding, finding_index)
                if site is not None:
                    # One entry per distinct site; the first finding index wins deterministically.
                    unverified.setdefault(site.sort_key(), site)

        # Count totals
        for domain in self.domains.values():
            domain.total_endpoints = self._count_routes(domain.routes)

        self.unverified_request_sites = [unverified[key] for key in sorted(unverified)]
        return self.domains

    @staticmethod
    def _unverified_site(finding: Finding, finding_index: int) -> UnverifiedRequestSite | None:
        """Project one ``request_site_candidate`` finding to its method + URL shape."""
        url = finding.extracted_value
        if not url:
            return None
        metadata = finding.metadata if isinstance(finding.metadata, dict) else {}
        raw_method = metadata.get("expected_method")
        method = (
            raw_method.strip().upper()
            if isinstance(raw_method, str) and raw_method.strip()
            else _UNKNOWN_METHOD
        )
        family = metadata.get("request_family")
        evidence = finding.evidence
        return UnverifiedRequestSite(
            method=method,
            url=url,
            request_family=family if isinstance(family, str) and family else "unknown",
            source=evidence.file_url or "",
            line=evidence.line if isinstance(evidence.line, int) else 0,
            finding_index=finding_index,
        )

    def endpoint_locations(self, finding: Finding) -> list[EndpointLocation]:
        """Return the route-tree location(s) of one endpoint finding.

        A single-site report yields exactly the parsed location. In a multi-target report a relative
        endpoint yields one location per site that requested it (:func:`target_endpoint_urls`); one
        nothing attributes stays in the ``(relative)`` bucket.
        """
        value = finding.extracted_value
        if not value:
            return []
        domain, path, query = self._parse_endpoint(value)
        own = tuple(tid for tid in finding.target_ids if tid in self.target_origins)
        if domain == RELATIVE_DOMAIN and self.target_origins:
            placed = []
            for url, target_ids in target_endpoint_urls(finding, value, self.target_origins):
                placed_domain, placed_path, placed_query = self._parse_endpoint(url)
                base_url = _http_origin(url)
                if placed_domain != RELATIVE_DOMAIN and base_url is not None:
                    placed.append(
                        EndpointLocation(
                            placed_domain, base_url, placed_path, placed_query, target_ids
                        )
                    )
            if placed:
                return placed
        return [EndpointLocation(domain, _domain_base(domain), path, query, own)]

    def _process_finding(self, finding: Finding, finding_index: int) -> None:
        """Process a single endpoint finding into the API map."""
        method = (finding.metadata or {}).get("method", "GET")
        for location in self.endpoint_locations(finding):
            self._add_route(location, method, finding, finding_index)

    def _add_route(
        self, location: EndpointLocation, method: str, finding: Finding, finding_index: int
    ) -> None:
        if not location.path:
            return

        # Get or create domain
        if location.domain not in self.domains:
            self.domains[location.domain] = APIDomain(
                domain=location.domain, base_url=location.base_url
            )
        api_domain = self.domains[location.domain]

        # Normalize path: /api/v1/users/{id} pattern
        normalized_path = self._normalize_path(location.path)

        # Build route tree
        segments = [s for s in normalized_path.split("/") if s]
        if not segments:
            return
        current_routes = api_domain.routes
        full_path = ""

        for i, segment in enumerate(segments):
            full_path += f"/{segment}"

            if segment not in current_routes:
                current_routes[segment] = APIRoute(path=full_path)

            route = current_routes[segment]

            # Last segment → add method and source info
            if i == len(segments) - 1:
                route.add_method(method)
                route.finding_count += 1
                route.finding_indexes.append(finding_index)
                route.sources.append(finding.evidence.file_url)
                route.target_ids.update(location.target_ids)

                # Extract parameters from normalized path (has {id}, {uuid} placeholders)
                self._extract_parameters(route, normalized_path, location.query, finding)

            current_routes = route.children

    def _parse_endpoint(self, value: str) -> tuple[str, str, str]:
        """Parse endpoint into (domain, path, query)."""
        # Template literals
        value = re.sub(r"\$\{[^}]{0,1024}\}", "{param}", value)

        if value.startswith(("http://", "https://", "//")):
            parsed = urlparse(value)
            domain = parsed.netloc or RELATIVE_DOMAIN
            return domain, parsed.path or "/", parsed.query
        elif value.startswith("/"):
            # Split path and query string for relative paths
            if "?" in value:
                path, query = value.split("?", 1)
            else:
                path, query = value, ""
            return RELATIVE_DOMAIN, path, query
        else:
            if "?" in value:
                path, query = value.split("?", 1)
            else:
                path, query = value, ""
            return RELATIVE_DOMAIN, f"/{path}", query

    def _normalize_path(self, path: str) -> str:
        """Normalize path by replacing IDs with parameter placeholders."""
        segments = path.split("/")
        normalized = []

        for segment in segments:
            if not segment:
                continue

            # Dollar-sign template placeholder
            if segment.startswith("$"):
                normalized.append("{id}")
                continue

            # Any placeholder segment (`{param}` from a template, `{id}`, `{uuid}`, ...) collapses to
            # ONE canonical key so a template-param instance and a concrete-id instance of the same
            # route map to the SAME tree node instead of fragmenting into two siblings (which
            # double-counted the endpoint and inflated total_endpoints).
            if segment.startswith("{") and segment.endswith("}"):
                normalized.append("{id}")
                continue

            # Pure numeric → likely an ID
            if segment.isdigit():
                normalized.append("{id}")
                continue

            # UUID pattern
            if re.match(
                r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$",
                segment,
                re.IGNORECASE,
            ):
                normalized.append("{uuid}")
                continue

            # Hex string that looks like an ID (24+ chars)
            if re.match(r"^[0-9a-f]{24,}$", segment, re.IGNORECASE):
                normalized.append("{id}")
                continue

            # FUZZ placeholder
            if segment == "FUZZ":
                normalized.append("{param}")
                continue

            normalized.append(segment)

        return "/" + "/".join(normalized)

    def _extract_parameters(
        self,
        route: APIRoute,
        path: str,
        query: str,
        finding: Finding,
    ) -> None:
        """Extract parameters from endpoint."""
        existing_names = {p.name for p in route.parameters}

        # Path parameters
        for match in re.finditer(r"\{(\w+)\}", path):
            name = match.group(1)
            if name not in existing_names:
                route.parameters.append(APIParameter(name=name, location="path"))
                existing_names.add(name)

        # Query parameters
        if query:
            try:
                params = parse_qs(query)
                for name in params:
                    if name not in existing_names:
                        route.parameters.append(
                            APIParameter(
                                name=name,
                                location="query",
                                example=params[name][0] if params[name] else "",
                            )
                        )
                        existing_names.add(name)
            except Exception:
                pass

    def _count_routes(self, routes: dict[str, APIRoute]) -> int:
        """Count total routes recursively."""
        count = 0
        for route in routes.values():
            if route.methods:
                count += 1
            count += self._count_routes(route.children)
        return count

    def to_tree_string(self) -> str:
        """Generate ASCII tree representation of API map.

        The replayable route tree comes first; unverified request sites, when present, follow in a
        separately headed section so they cannot be read as replayable routes.
        """
        lines = []

        for domain_name, domain in sorted(self.domains.items()):
            lines.append(f"{domain_name} ({domain.total_endpoints} endpoints)")
            self._tree_routes(domain.routes, lines, prefix="")
            lines.append("")

        if self.unverified_request_sites:
            lines.append(
                f"{UNVERIFIED_SECTION_TITLE} ({len(self.unverified_request_sites)}) "
                f"-- {UNVERIFIED_SECTION_NOTE}"
            )
            last = len(self.unverified_request_sites) - 1
            for index, site in enumerate(self.unverified_request_sites):
                connector = "└── " if index == last else "├── "
                source = site.source.rsplit("/", 1)[-1] or "?"
                lines.append(
                    f"{connector}[{site.method}] {site.url}  "
                    f"({site.request_family} @ {source}:{site.line})"
                )
            lines.append("")

        return "\n".join(lines)

    def _tree_routes(
        self,
        routes: dict[str, APIRoute],
        lines: list[str],
        prefix: str,
    ) -> None:
        """Build tree lines recursively."""
        items = sorted(routes.items())

        for i, (name, route) in enumerate(items):
            is_last = i == len(items) - 1
            connector = "└── " if is_last else "├── "
            extension = "    " if is_last else "│   "

            # Format: segment [METHODS] (N findings)
            methods_str = ""
            if route.methods:
                methods_str = f" [{', '.join(sorted(route.methods))}]"

            params_str = ""
            if route.parameters:
                param_names = [p.name for p in route.parameters]
                params_str = f" ?{', '.join(param_names)}"

            lines.append(f"{prefix}{connector}/{name}{methods_str}{params_str}")

            if route.children:
                self._tree_routes(route.children, lines, prefix + extension)

    def to_json(self) -> str:
        """Generate JSON representation of the replayable route tree (domain -> routes)."""
        data = {
            name: domain.to_dict(
                include_finding_indexes=self.include_finding_indexes,
            )
            for name, domain in sorted(self.domains.items())
        }
        return json.dumps(data, indent=2, ensure_ascii=False)

    def unverified_to_json(self) -> str:
        """Generate the separate JSON document for unverified request sites."""
        data = {
            "section": "unverified_request_sites",
            "note": UNVERIFIED_SECTION_NOTE,
            "total": len(self.unverified_request_sites),
            "request_sites": [
                site.to_dict(include_finding_index=self.include_finding_indexes)
                for site in self.unverified_request_sites
            ],
        }
        return json.dumps(data, indent=2, ensure_ascii=False)


def build_api_map(
    report: Report | JournalCommandReport,
    *,
    include_finding_indexes: bool = False,
) -> APIMapBuilder:
    """Build API map from report."""
    builder = APIMapBuilder(include_finding_indexes=include_finding_indexes)
    builder.build(report)
    return builder
