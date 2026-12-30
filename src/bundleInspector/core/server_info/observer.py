"""The one object the collection lanes report responses to. It never raises into a lane."""

from __future__ import annotations

import hashlib
import logging
import ssl
from collections.abc import Awaitable, Callable, Collection, Coroutine, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any
from urllib.parse import urlsplit

from bundleInspector.core.runtime_observation import canonical_origin_identity
from bundleInspector.core.server_info.facts import (
    FRONT_STATUSES,
    ServerFact,
    clean_text,
    sample_url,
)

if TYPE_CHECKING:
    from bundleInspector.collector.scope import ScopePolicy
    from bundleInspector.core.server_info.catalog import Catalog
    from bundleInspector.core.server_info.matching import ResponseView
    from bundleInspector.core.server_info.page_facts import Document
    from bundleInspector.core.server_info.state import ServerInfoState
    from bundleInspector.storage.models import JSAsset

logger = logging.getLogger(__name__)
MAX_HEADERS = 256
MAX_HEADER_CHARS = 1024
MAX_COOKIE_LINE = 8192
MAX_BODY_BYTES = 65536
MAX_PAGE_VALUES = 512
MAX_CERTIFICATES = 256
MAX_PEERS = 512
# The lane whose requests are guesses: the same page for two of them is a "not found" page.
GUESSING_LANE = "manifest"
# Catalogue fields that belong to the page of a response, and the kind of fact they become.
_PAGE_KINDS = {"body": "body_marker", "json_keys": "body_marker"}
_NAMED_KINDS = frozenset({"header", "html_meta", "html_attr", "certificate"})


@dataclass
class _Response:
    """What every fact of one response has in common."""

    lane: str
    url: str
    origin: str
    status: int  # 0 when a connection showed something without an HTTP response
    authenticated: bool
    pairs: list[tuple[str, str]]  # lower-case name, value cut to what is examined
    order_reliable: bool = True
    signatures: set[str] = field(default_factory=set)  # everything the response matched
    blocked: bool = False  # it is the page of something that refused the request


class ServerInfoObserver:
    def __init__(
        self, state: ServerInfoState, scope: Callable[[], ScopePolicy],
        authenticated: Callable[[str], bool] = lambda url: False,
    ) -> None:
        self._state = state
        self._scope = scope
        # Asked of the configuration: a request header may hold a credential and is never read.
        self._authenticated = authenticated
        self._failed = False
        self._certificates: set[tuple[str, str]] = set()
        self._browser_details: set[str] = set()
        self._peers: dict[tuple[str, int], str] = {}

    @property
    def active(self) -> bool:
        return self._state.enabled

    def guard(self, action: Callable[..., Any], *args: Any) -> Any:
        """Run one observation; a failure costs server information, never the scan."""
        try:
            return action(*args) if self._state.enabled else None
        except Exception as error:
            self.failed(error)
            return None

    def failed(self, error: Exception) -> None:
        self._state.mark_incomplete("internal_error")
        if not self._failed:
            self._failed = True
            logger.warning("server info observation failed: %s", type(error).__name__)

    # --- lanes --------------------------------------------------------------------------------

    def hook(self, lane: str) -> Callable[[Any], Awaitable[None]]:
        async def on_response(response: Any) -> None:
            self.guard(self._observe_response, lane, response)
        return on_response

    def request_hook(self) -> Callable[[Any], Awaitable[None]]:
        """The host of every request, before its name is resolved."""
        async def on_request(request: Any) -> None:
            self.guard(self._observe_request, request)
        return on_request

    def observe_body(
        self, lane: str, url: str, status: int, headers: Iterable[tuple[str, str]], prefix: bytes, body_length: int,
    ) -> None:
        """A response whose body the lane already holds; ``prefix`` is the part that is examined."""
        self.guard(self._observe_body, lane, url, status, headers, prefix, body_length)

    def observe_peer(self, host: str, port: int, address: str) -> None:
        """The address a connection of the browser went to; its response has yet to come."""
        if self._state.enabled and (len(self._peers) < MAX_PEERS or (host.lower(), port) in self._peers):
            self._peers[host.lower(), port] = address

    def observe_browser_response(self, response: Any, *, replayed: bool = False) -> Coroutine[Any, Any, None] | None:
        """Headers of a browser response, and the work that has to be awaited for it, if any."""
        if replayed:
            return None
        found: Coroutine[Any, Any, None] | None = self.guard(self._observe_browser_response, response)
        return found

    def observe_script(self, asset: JSAsset, summary: dict[str, Any] | None) -> None:
        """What the analysis of a script found (``script_facts.technology_summary``)."""
        if summary is not None:
            self.guard(self._observe_script, asset, summary)

    def observe_runtime(self, url: str, lines: Sequence[str]) -> None:
        """Global names and marks of a page the browser has open."""
        self.guard(self._observe_runtime, url, lines)

    # --- common -------------------------------------------------------------------------------

    def _origin(self, url: str) -> str | None:
        scope = self._scope()
        if not (scope.is_allowed(url) and scope.is_first_party(url)):
            return None
        return canonical_origin_identity(url)

    def _response(
        self, lane: str, url: str, status: int, headers: Iterable[tuple[str, str]], *, order_reliable: bool = True,
    ) -> _Response | None:
        origin = self._origin(url)
        if origin is None:
            return None
        pairs = []
        for name, value in list(headers)[:MAX_HEADERS]:
            lower = clean_text(name.lower(), 128)[0]
            limit = MAX_COOKIE_LINE if lower == "set-cookie" else MAX_HEADER_CHARS
            pairs.append((lower, value[:limit].strip()))
        return _Response(lane, url, origin, status, bool(self._authenticated(url)), pairs, order_reliable)

    def _add(
        self, response: _Response, kind: str, name: str, value: str, signatures: Iterable[str] = (), *,
        blocked: bool = False, page: bool = False, truncated: bool = False, front: bool = False,
        several_urls: bool = False,
    ) -> None:
        text, cut = clean_text(value)
        self._state.facts.add(ServerFact(
            origin=response.origin, kind=kind, field=clean_text(name)[0], value=text, truncated=cut or truncated,
            lanes={response.lane},
            status_classes={min(max(response.status // 100, 1), 9)} if response.status else set(),
            sample_url=sample_url(response.url), sample_status=response.status or None,
            signatures=tuple(sorted(signatures)), block_page=blocked,
            front_status=front or (
                page and response.status in FRONT_STATUSES and response.lane != "probe_methods"),
            several_urls=several_urls,
            authenticated=response.authenticated, order_reliable=response.order_reliable,
        ))

    @staticmethod
    def _view(response: _Response) -> ResponseView:
        """The headers and cookies of one response by catalogue field."""
        from bundleInspector.core.server_info.cookies import (
            cookie_shape,
            derived_name,
            inner_cookie_name,
            split_cookie,
        )
        from bundleInspector.core.server_info.matching import ResponseView

        values: dict[str, list[str]] = {}
        for name, value in response.pairs:
            values.setdefault(f"header:{name}", []).append(value)
            if name == "set-cookie":
                cookie, content = split_cookie(value)
                values.setdefault("cookie_name", []).extend(filter(None, (cookie, inner_cookie_name(cookie))))
                shape = cookie_shape(cookie, content)
                if shape is not None:
                    values.setdefault("cookie_shape", []).append(shape)
                    values.setdefault(f"cookie_shape:{cookie}", []).append(shape)
                derived = derived_name(cookie, response.url)
                if derived is not None:
                    values.setdefault("derived_name", []).append(" ".join(filter(None, derived)))
        values["header_name"] = list(dict.fromkeys(name for name, _ in response.pairs))
        return ResponseView(status=response.status, values=values)

    # --- headers ------------------------------------------------------------------------------

    def _observe_request(self, request: Any) -> None:
        if "dns" in self._state.probe_groups and self._origin(str(request.url)) is not None:
            self._state.facts.attempt(request.url.raw_host.decode("ascii").lower())

    def _observe_response(self, lane: str, response: Any) -> None:
        status = int(response.status_code)
        raw = [(name.decode("latin-1"), value.decode("latin-1")) for name, value in response.headers.raw]
        found = self._response(lane, str(response.url), status, raw)
        if found is None:
            return
        version = (response.extensions.get("http_version") or b"").decode("latin-1")
        self._observe_headers(
            found, [name for name, _ in raw[:MAX_HEADERS]] if version.startswith("HTTP/1") else [],
            str(response.reason_phrase) if version.startswith("HTTP/1") else None,
        )
        if version:
            self._add(found, "http_version", "", version[:16])
        stream = response.extensions.get("network_stream")
        if stream is not None:
            peer = stream.get_extra_info("server_addr")
            if peer:
                self._add_address(found, str(peer[0]))
            self._observe_tls(found, stream.get_extra_info("ssl_object"))

    def _observe_headers(self, response: _Response, names: Sequence[str], phrase: str | None) -> None:
        """Everything the header section shows. ``names`` are the names as sent over HTTP/1.x."""
        from bundleInspector.core.server_info.catalog import KEPT_HEADERS, load_catalog
        from bundleInspector.core.server_info.matching import matching_signatures
        from bundleInspector.core.server_info.response_facts import (
            REMAPPED_SERVER,
            hide_internal_addresses,
            is_standard_header,
            order_family,
            unusual_status_line,
        )

        catalog = load_catalog()
        self._state.facts.response(response.origin, response.status)
        view = self._view(response)
        view.header_names = names
        family = order_family(names)
        if family is not None:
            view.values["header_order"] = [family]
        line = None if phrase is None else unusual_status_line(response.status, phrase)
        if line is not None:
            view.values["status_line"] = [line]
        # A header set and the spelling of the names belong to the response, not to one value.
        view.values["header_set"] = [""]
        view.values["header_name"].append("")
        matched = self._add_matches(response, view, catalog, body=False)
        for name, value in response.pairs:
            if name in KEPT_HEADERS:
                if (f"header:{name}", value) not in matched:
                    self._add_value(response, f"header:{name}", value, {}, catalog)
                if len(value) >= MAX_HEADER_CHARS:
                    self._add(response, "header_size", name, f"over-{MAX_HEADER_CHARS}")
            elif not (is_standard_header(name) or catalog.knows_header(name) or ("header_name", name) in matched):
                self._add(response, "header_name", name, "")
        for value in view.values.get(f"header:{REMAPPED_SERVER}", ()):
            behind = matching_signatures(view, "header:server", value, catalog)
            if behind:
                self._add(response, "header", REMAPPED_SERVER, hide_internal_addresses(value), behind)
        self._observe_validator(response, None, catalog)
        self._note_file(response, None)

    def _add_matches(
        self, response: _Response, view: ResponseView, catalog: Catalog, *, body: bool,
        fields: Collection[str] | None = None,
    ) -> set[tuple[str, str]]:
        """Facts of every value a signature knows; ``body`` as in ``matching_signatures``. With
        ``fields`` only these speak, but the conditions of a signature still see the whole response."""
        from bundleInspector.core.server_info.matching import matching_signatures

        matches = {
            (name, value): found
            for name, values in view.values.items() if name in catalog.by_field and (fields is None or name in fields)
            for value in dict.fromkeys(values[:MAX_PAGE_VALUES])
            if (found := matching_signatures(view, name, value, catalog, body=body))
        }
        identifiers = {identifier for found in matches.values() for identifier in found}
        response.signatures |= identifiers
        blocked = body and any(catalog.signatures[identifier].family == "block_page" for identifier in identifiers)
        response.blocked = response.blocked or blocked
        for (name, value), found in matches.items():
            self._add_value(response, name, value, found, catalog, blocked=blocked, page=body, view=view)
        return set(matches)

    def _add_value(
        self, response: _Response, catalog_field: str, value: str, found: dict[str, str], catalog: Catalog, *,
        blocked: bool = False, page: bool = False, view: ResponseView | None = None,
    ) -> None:
        """One observed value as a fact, in the form its signatures allow to keep."""
        from bundleInspector.core.server_info.catalog import KEPT_HEADERS, SEARCH_FIELDS
        from bundleInspector.core.server_info.matching import matched_groups
        from bundleInspector.core.server_info.response_facts import (
            fill_shape,
            hide_internal_addresses,
            strictest_policy,
        )

        kind, _, name = catalog_field.partition(":")
        if kind in SEARCH_FIELDS or kind == "json_keys":
            # Many signatures look into the same text: each one keeps only the part it found.
            for identifier, text in found.items():
                keeps = catalog.signatures[identifier].value_policy == "keep" and kind != "json_keys"
                self._add(
                    response, _PAGE_KINDS.get(kind, kind), identifier if kind in _PAGE_KINDS else name,
                    hide_internal_addresses(text) if keeps else "", (identifier,), blocked=blocked, page=page)
            return
        policies = {catalog.signatures[identifier].value_policy: identifier for identifier in sorted(found)}
        policy = strictest_policy(list(policies)) if policies else (
            "keep" if name in KEPT_HEADERS else "name_only")
        stored = ""
        if policy == "keep":
            stored = hide_internal_addresses(value)
        elif policy.startswith("shape:"):
            groups = matched_groups(catalog.signatures[policies[policy]], catalog_field, value)
            stored = fill_shape(policy.removeprefix("shape:"), groups.get)
        if kind == "cookie_name":
            name, stored = stored if policy.startswith("shape:") else value, ""
        elif kind == "header_name":
            name, stored = value, ""
        elif kind == "cookie_shape":
            stored = value
        elif kind == "address":
            kind, stored = "peer_address", value
        elif kind not in _NAMED_KINDS:
            name = ""
        self._add(response, kind, name, stored, found, blocked=blocked, page=page,
                  truncated=catalog_field.startswith("header:") and len(value) >= MAX_HEADER_CHARS)

    def _observe_validator(self, response: _Response, body_length: int | None, catalog: Catalog) -> None:
        """An entity tag that repeats the time and the size of the file names the server that made it.

        Judged from the headers when they tell the size, and from the length of the body otherwise.
        """
        from bundleInspector.core.server_info.matching import ResponseView, matching_signatures
        from bundleInspector.core.server_info.response_facts import read_validator

        for name, size in read_validator(response.status, dict(reversed(response.pairs)), body_length):
            value = f"{name} {'size' if size else 'time'}"
            view = ResponseView(status=response.status, decoded={"validator": [(name, size)]})
            found = matching_signatures(view, "validator", value, catalog)
            if found:
                self._add(response, "validator", "etag", value, found)

    # --- connections --------------------------------------------------------------------------

    def _add_address(self, response: _Response, address: str) -> None:
        from bundleInspector.core.server_info.catalog import load_catalog
        from bundleInspector.core.server_info.matching import ResponseView, matching_signatures

        view = ResponseView(values={"address": [address]})
        self._add(response, "peer_address", "", address, matching_signatures(view, "address", address, load_catalog()))

    def _observe_tls(self, response: _Response, connection: Any) -> None:
        der = connection.getpeercert(binary_form=True) if connection is not None else None
        if der:
            cipher = connection.cipher()
            self._add_certificate(
                response, der, connection.context.verify_mode == ssl.CERT_REQUIRED, version=connection.version(),
                cipher=cipher[0] if cipher else None, alpn=connection.selected_alpn_protocol())

    def _add_certificate(self, response: _Response, der: bytes, verified: bool, **connection: str | None) -> None:
        """``verified`` means: the connection would have failed for an authority it does not trust."""
        from bundleInspector.core.server_info.catalog import load_catalog
        from bundleInspector.core.server_info.certificates import read_certificate
        from bundleInspector.core.server_info.matching import ResponseView

        seen = (response.origin, hashlib.sha256(der).hexdigest())
        if seen in self._certificates or len(self._certificates) >= MAX_CERTIFICATES:
            return
        self._certificates.add(seen)
        items, summary = read_certificate(der)
        self._state.facts.add_tls(response.origin, {
            **summary, "verified": verified,
            **{name: clean_text(value)[0] if value else None for name, value in connection.items()},
        })
        view = ResponseView(values={f"certificate:{name}": values for name, values in items.items()})
        self._add_matches(response, view, load_catalog(), body=False)

    # --- bodies -------------------------------------------------------------------------------

    def _observe_body(
        self, lane: str, url: str, status: int, headers: Iterable[tuple[str, str]], prefix: bytes, body_length: int,
    ) -> None:
        from bundleInspector.core.server_info.catalog import load_catalog

        response = self._response(lane, url, status, headers)
        if response is None:
            return
        catalog = load_catalog()
        self._observe_validator(response, body_length, catalog)
        self._note_file(response, body_length)
        if not prefix:
            return
        page = self._observe_page(response, prefix, body_length, catalog)
        if lane == GUESSING_LANE and status == 200 and page.is_html:
            self._add(response, "body_template", "", page.template)
        if self._state.probe_groups and not response.blocked:
            self._note_page(response, page, catalog)

    def _observe_page(
        self, response: _Response, prefix: bytes, body_length: int, catalog: Catalog, view: ResponseView | None = None,
    ) -> Document:
        """Everything the start of a body shows, together with the header section it came with."""
        from bundleInspector.core.server_info.page_facts import read_document

        view = view or self._view(response)
        view.body_length = body_length
        kind = next((value for name, value in response.pairs if name == "content-type"), "")
        page = read_document(prefix[:MAX_BODY_BYTES], kind, response.url, catalog.html_names)
        view.values |= {"body": [page.text], "title": page.title, "json_keys": page.json_keys, **page.tags}
        view.values["asset_path"] = self._own_paths(view.values.get("asset_path", ()))
        self._add_matches(response, view, catalog, body=True)
        return page

    def _own_paths(self, addresses: Iterable[str]) -> list[str]:
        """Paths of the page's files on the scanned site: a file of another site is not its product."""
        scope = self._scope()
        paths = []
        for address in addresses:
            origin = address.partition("://")[2]
            if origin and scope.is_first_party(address):
                paths.append("/" + origin.partition("/")[2])
        return list(dict.fromkeys(paths))

    # --- leads for probes ---------------------------------------------------------------------

    def _note_file(self, response: _Response, body_length: int | None) -> None:
        if "range" in self._state.probe_groups and response.status == 200:
            lead = self._state.lead(response.origin)
            if lead is not None:
                lead.note_file(
                    response.url, response.status, dict(reversed(response.pairs)), body_length,
                    authenticated=response.authenticated)

    def _note_page(self, response: _Response, page: Document, catalog: Catalog) -> None:
        from bundleInspector.core.server_info.leads import icon_links, takeover_marks

        groups = self._state.probe_groups
        lead = self._state.lead(response.origin)
        if lead is None:
            return
        lead.note_page(page, response.status, dict(reversed(response.pairs)), groups)
        if "dns" in groups and response.status >= 400:
            # A page that only writes about such a text is no error.
            lead.note_services(takeover_marks(page.text, catalog.takeover_services))
        if "icon" in groups and (response.status < 400 or response.status == 404):
            for _, address in icon_links(page):
                if address[:5].lower() == "data:":
                    self._observe_inline_icon(response, address, catalog)

    def _observe_inline_icon(self, response: _Response, address: str, catalog: Catalog) -> None:
        """An icon the page holds itself needs no request. Public lists know it by two hashes."""
        from bundleInspector.core.server_info.icons import icon_value
        from bundleInspector.core.server_info.leads import data_uri

        content, text = data_uri(address)
        for value in filter(None, (icon_value(content), icon_value(content, text) if text else None)):
            self.add_probe_value(response, "icon_hash", value, self._view(response), catalog)

    # --- answers to probes --------------------------------------------------------------------

    def observe_reply(
        self, lane: str, url: str, status: int, headers: Sequence[tuple[str, str]], phrase: str | None,
        body: bytes, *, ordinary: bool = True, also: Sequence[str] = (),
    ) -> tuple[_Response, ResponseView, Document] | None:
        """Facts of the answer to a probe. Unlike the lanes of the scan it raises: a probe group fails
        alone. An answer to a request that no browser sends (``ordinary`` is false) speaks only
        through its page and the fields in ``also``: what its header section looks like says nothing
        about other responses."""
        from bundleInspector.core.server_info.catalog import load_catalog
        from bundleInspector.core.server_info.response_facts import unusual_status_line

        response = self._response(lane, url, status, headers)
        if response is None:
            return None
        catalog = load_catalog()
        view = self._view(response)
        if ordinary:
            self._observe_headers(response, [name for name, _ in headers[:MAX_HEADERS]], phrase)
        else:
            line = None if phrase is None else unusual_status_line(status, phrase)
            if line is not None:
                view.values["status_line"] = [line]
            self._add_matches(response, view, catalog, body=False, fields={"status_line", *also})
        page = self._observe_page(response, body[:MAX_BODY_BYTES], len(body), catalog, view)
        return response, view, page

    def bare_response(self, lane: str, url: str) -> tuple[_Response, ResponseView] | None:
        """A connection that showed something before, or instead of, an HTTP response."""
        from bundleInspector.core.server_info.matching import ResponseView

        response = self._response(lane, url, 0, ())
        return None if response is None else (response, ResponseView())

    def add_connection(self, response: _Response, connection: Any) -> None:
        """The certificate and the parameters of a connection that offered HTTP/2, too."""
        self._observe_tls(response, connection)
        if connection.selected_alpn_protocol() == "h2":
            self._add(response, "http_version", "", "HTTP/2")

    def add_path(self, response: _Response, path: str) -> None:
        """The address of a file the site answered with a file: products are known by such paths."""
        from bundleInspector.core.server_info.catalog import load_catalog
        from bundleInspector.core.server_info.matching import ResponseView

        self._add_matches(
            response, ResponseView(status=response.status, values={"asset_path": [path]}), load_catalog(), body=True)

    def add_same_page(self, response: _Response, page: Document) -> None:
        """The page a site gives for addresses that do not exist, seen for two of them."""
        self._add(response, "body_template", "", page.template, several_urls=True)

    def add_probe_value(
        self, response: _Response, name: str, value: str, view: ResponseView, catalog: Catalog, *,
        from_edge: bool = False,
    ) -> dict[str, str]:
        """A probe result as a fact, with the signatures this one answer satisfies. ``from_edge``: a
        shared cache made this part of the answer itself."""
        from bundleInspector.core.server_info.matching import matched_groups, probe_matches
        from bundleInspector.core.server_info.response_facts import fill_shape, strictest_policy

        found = probe_matches(view, name, value, catalog)
        policies = {catalog.signatures[identifier].value_policy: identifier for identifier in sorted(found)}
        policy = strictest_policy(list(policies)) if policies else "keep"
        if policy.startswith("shape:"):
            groups = matched_groups(catalog.signatures[policies[policy]], name, value)
            value = fill_shape(policy.removeprefix("shape:"), groups.get)
        response.signatures |= set(found)
        self._add(response, "probe", name, value, found, blocked=response.blocked, front=from_edge)
        return found

    # --- scripts ------------------------------------------------------------------------------

    def _observe_script(self, asset: JSAsset, summary: dict[str, Any]) -> None:
        """A script runs in the pages that load it, so it speaks for their hosts, not for the host
        that stores the file. Without a page of the scan the file's own host is what is left."""
        from bundleInspector.core.server_info.script_facts import signal_values

        own = self._origin(asset.url)
        if not asset.is_first_party or own is None:
            return
        pages = {self._origin(page) for page in (asset.load_context, *(item.load_context for item in asset.provenance))
                 if page and page != asset.url}
        values = signal_values(summary)
        for origin in sorted(filter(None, pages)) or [own]:
            self._add_script_values("script", asset.url, origin, values, complete=not (
                summary["partial"] or summary["truncated"]))

    def _observe_runtime(self, url: str, lines: Sequence[str]) -> None:
        origin = self._origin(url)
        if origin is not None and lines:
            self._add_script_values("headless", url, origin, {"script:runtime": lines}, complete=True)

    def _add_script_values(
        self, lane: str, url: str, origin: str, values: Mapping[str, Iterable[str]], *, complete: bool,
    ) -> None:
        from bundleInspector.core.server_info.catalog import load_catalog
        from bundleInspector.core.server_info.matching import ResponseView, matching_signatures

        catalog = load_catalog()
        view = ResponseView(values={name: list(found) for name, found in values.items()})
        for name, found in view.values.items():
            for value in found:
                # In a script that was read in part, a missing name proves nothing.
                matched = [identifier for identifier in matching_signatures(view, name, value, catalog)
                           if complete or not catalog.signatures[identifier].conditions.absent]
                if matched:
                    self._state.facts.add(ServerFact(
                        origin=origin, kind="script", field=name.partition(":")[2], value=clean_text(value)[0],
                        lanes={lane}, sample_url=sample_url(url), signatures=tuple(sorted(matched))))

    # --- browser ------------------------------------------------------------------------------

    def _observe_browser_response(self, response: Any) -> Coroutine[Any, Any, None] | None:
        """The browser hands out names in lower case and in an order of its own."""
        found = self._response(
            "headless", str(response.url), int(response.status), response.headers.items(), order_reliable=False)
        if found is None:
            return None
        # Joined by the browser; the lines come from `headers_array`.
        found.pairs = [pair for pair in found.pairs if pair[0] != "set-cookie"]
        self._observe_headers(found, (), None)
        site = urlsplit(found.origin)
        address = self._peers.get((site.hostname or "", site.port or 0))
        if address is not None:
            self._add_address(found, address)
        document = response.request.resource_type == "document"
        if not document and found.origin in self._browser_details:
            return None
        self._browser_details.add(found.origin)
        return self._browser_response_details(response, found, document and found.status >= 400)

    async def _browser_response_details(self, response: Any, found: _Response, read_body: bool) -> None:
        try:
            lines = [(item["name"].lower(), item["value"]) for item in await response.headers_array()]
            cookies = [pair for pair in lines if pair[0] == "set-cookie"]
            if cookies:
                self.guard(self._observe_browser_cookies, found, cookies)
            details = await response.security_details()
            if details and details.get("subjectName"):
                self.guard(self._observe_browser_tls, found, details)
            if read_body:
                body = await response.body()
                self.observe_body(
                    "headless", found.url, found.status, [*found.pairs, *cookies], body[:MAX_BODY_BYTES], len(body))
        except Exception:
            # The page or its context went away: the other lanes still see this server.
            logger.debug("browser response details were not available", exc_info=True)

    def _observe_browser_cookies(self, found: _Response, cookies: list[tuple[str, str]]) -> None:
        from bundleInspector.core.server_info.catalog import load_catalog

        view = self._view(_Response(
            found.lane, found.url, found.origin, found.status, found.authenticated,
            [(name, value[:MAX_COOKIE_LINE]) for name, value in cookies[:MAX_HEADERS]]))
        view.values = {name: values for name, values in view.values.items()
                       if name.startswith("cookie_") or name == "derived_name"}
        self._add_matches(found, view, load_catalog(), body=False)

    def _observe_browser_tls(self, found: _Response, details: dict[str, Any]) -> None:
        """Names only: the browser does not hand out the certificate, nor who vouches for it."""
        def text(name: str) -> str | None:
            value = details.get(name)
            return clean_text(value)[0] if value else None

        self._state.facts.add_tls(found.origin, {
            "fingerprint": "", "verified": False, "version": text("protocol"), "cipher": None, "alpn": None,
            "issuer": text("issuer"), "subject": text("subjectName"), "san_count": 0, "san_sample": [],
        })


def response_hooks(observer: ServerInfoObserver | None, lane: str) -> dict[str, Any]:
    """Client arguments of one lane; none without an active observer."""
    if observer is None or not observer.active:
        return {}
    return {"event_hooks": {"request": [observer.request_hook()], "response": [observer.hook(lane)]}}


def observe_response_body(observer: ServerInfoObserver | None, lane: str, response: Any) -> None:
    """Report a body the lane already holds. Never raises, for response doubles either."""
    if observer is None or not observer.active:
        return
    try:
        content = response.content
        if not isinstance(content, bytes) or not content:
            return
        arguments = (str(response.url), int(response.status_code), response.headers.multi_items())
    except Exception:
        return
    observer.observe_body(lane, *arguments, content[:MAX_BODY_BYTES], len(content))


def observe_download(observer: ServerInfoObserver | None, response: Any, url: str, body_length: int) -> None:
    """Report the decoded length of a downloaded script; its body is not a page."""
    if observer is None or not observer.active:
        return
    try:
        arguments = (url, int(response.status_code), response.headers.multi_items())
    except Exception:
        return
    observer.observe_body("download", *arguments, b"", body_length)
