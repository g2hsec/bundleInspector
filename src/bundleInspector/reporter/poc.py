"""Render replayable request material from an endpoint finding's request model (F02 §14.3).

A finding's request is read from ``metadata.request_reconstruction`` (README §4.2) when it carries
one, and from the legacy ``metadata.request_contract`` otherwise, so reports written before the
reconstruction existed still render. Both sources are normalized into one :class:`RequestModel`;
four renderers turn that model into text:

* ``http``: an HTTP/1.1 message -- request line with path and query, ``Host``, headers, a blank
  line and the body;
* ``curl``: a POSIX-shell command (``-X``, ``-H``, ``--data-raw``, ``--form-string``);
* ``fetch``: a ``fetch(url, {method, headers, body})`` call whose body is the literal body text;
* ``powershell``: an ``Invoke-WebRequest`` command with PowerShell quoting.

One text is produced per absolute URL the analysis established, plus one for the URL template.
Extracted literals, credentials included, are preserved (2026-11-20 policy). A value analysis could
not resolve stays a visible ``{{name}}`` placeholder; the ``FUZZ`` and ``<name>`` styles are opt-in
renderings of the same tokens, never the default. Rendering never sends, schedules or authorizes a
request.
"""

from __future__ import annotations

import json
import re
from collections import Counter
from collections.abc import Callable, Iterator, Mapping, Sequence
from dataclasses import dataclass, replace
from typing import Any, Final, Literal
from urllib.parse import quote

from bundleInspector.core.finding_semantics import (
    is_replayable_http_finding,
    replayable_http_request_contract,
)
from bundleInspector.storage.models import Finding, Report

RequestFormat = Literal["http", "curl", "fetch", "powershell"]
PlaceholderStyle = Literal["braces", "fuzz", "angle"]

FORMATS: Final[tuple[RequestFormat, ...]] = ("http", "curl", "fetch", "powershell")
PLACEHOLDER_STYLES: Final[tuple[PlaceholderStyle, ...]] = ("braces", "fuzz", "angle")

# F02 §14.3: one rendered text is at most 128 KiB; past that its body is cut and marked.
MAX_TEXT_BYTES: Final = 128 * 1024
TRUNCATION_MARKER: Final = "…(truncated)"
# F02 §15.5: one finding's dashboard request fragment is at most 64 KiB.
MAX_FRAGMENT_BYTES: Final = 64 * 1024

# README §4.2 bounds. The producer already applies them; they are re-applied here because a
# stored report is input, not a promise.
_MAX_URLS: Final = 16
_MAX_NAMED_VALUES: Final = 64
_MAX_PLACEHOLDERS: Final = 64
_MAX_BODY_VARIANTS: Final = 8
_MAX_URL_VARIANTS: Final = 8
_MAX_CANDIDATES: Final = 5
_MAX_RPC_ACTIONS: Final = 64
_MAX_LEGACY_TOKEN_TEXT: Final = 1024

# A multipart body needs a boundary that is stable, so the rendered text is deterministic.
MULTIPART_BOUNDARY: Final = "----BundleInspectorFormBoundary"

# Verbs a request can establish. Anything else -- `UNKNOWN` above all -- means analysis did not
# establish the method, so replay material keeps that request commented out.
ESTABLISHED_METHODS: Final = frozenset({
    "GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "TRACE",
})

# README §4.3: basis ranking for absolute URLs. A basis the table does not know ranks just before
# the estimated candidates, which always come last.
_BASIS_RANK: Final[Mapping[str, int]] = {
    "literal": 1,
    "static_binding": 2,
    "module_export": 3,
    "member_path": 4,
    "client_config": 5,
    "page_location": 6,
    "page_relative": 7,
    "worker_relative": 8,
    "user_base_url": 9,
    "base_candidate": 11,
}
_UNKNOWN_BASIS_RANK: Final = 10
ESTIMATED_BASIS: Final = "base_candidate"

_CONFIDENCE_RANK: Final[Mapping[str, int]] = {"high": 0, "medium": 1, "low": 2}
_RECONSTRUCTION_CONFIDENCE_KEYS: Final = ("method", "url", "headers", "body")
_OPTION_KEYS: Final = ("credentials", "mode", "cache", "redirect")
_LIMIT_KEYS: Final = ("query_truncated", "headers_truncated", "placeholders_truncated")
# The values an entry's `omitted_if` lists and the names its `params_serializer` takes
# (`rules.request_reconstruction`).
_OMITTED_VALUES: Final = ("null", "undefined", "false")
_PARAMS_SERIALIZERS: Final = frozenset({"axios", "opaque"})
_BODY_KINDS: Final = frozenset({"none", "json", "text", "urlencoded", "form", "unknown"})
# Legacy contracts name a request-body kind `raw`; the reconstruction calls the same thing `text`.
_LEGACY_BODY_KINDS: Final[Mapping[str, str]] = {"raw": "text"}
_SHAPE_TYPES: Final = frozenset({
    "string", "number", "boolean", "null", "array", "object", "unknown",
})

_TOKEN_RE: Final = re.compile(r"\{\{[^{}]{1,512}\}\}")
# README §4.4 token names: an identifier or member path (location parts included) or `expr#N`.
_NAMED_TOKEN_RE: Final = re.compile(
    r"\{\{(?:[A-Za-z_$][A-Za-z0-9_$]*(?:\.[A-Za-z_$][A-Za-z0-9_$]*)*|expr#[0-9]+)\}\}"
)
_LEGACY_SEGMENT_RE: Final = re.compile(r"\$\{([^}]{0," + str(_MAX_LEGACY_TOKEN_TEXT) + r"})\}")
_PLACEHOLDER_NAME_RE: Final = re.compile(
    r"[A-Za-z_$][A-Za-z0-9_$]*(?:\.[A-Za-z_$][A-Za-z0-9_$]*)*"
)
_SCHEME_RE: Final = re.compile(r"[A-Za-z][A-Za-z0-9+.-]*://")
_METHOD_TOKEN_RE: Final = re.compile(r"[A-Z][A-Z0-9_-]*")
# PowerShell reads the typographic single quotes as quote characters too, so a single-quoted
# string doubles every one of them.
_POWERSHELL_QUOTES_RE: Final = re.compile(
    "['\N{LEFT SINGLE QUOTATION MARK}\N{RIGHT SINGLE QUOTATION MARK}"
    "\N{SINGLE LOW-9 QUOTATION MARK}\N{SINGLE HIGH-REVERSED-9 QUOTATION MARK}]"
)
_SURROGATE_RE: Final = re.compile("[" + chr(0xD800) + "-" + chr(0xDFFF) + "]")
# Placeholder tokens are masked with private-use code points while a URL is split, so a token
# such as `{{expr#1}}` is never read as URL syntax.
_MASK_OPEN: Final = chr(0xE000)
_MASK_CLOSE: Final = chr(0xE001)
_MASK_BASE: Final = 0xE100
# Characters a query component keeps verbatim when the generator appends it to a URL.
_QUERY_SAFE: Final = "/:@!$'()*,;?"


@dataclass(frozen=True, slots=True)
class NamedValue:
    """One query parameter or header: README §4.2 ``NamedValue``.

    ``replaces``: a query entry that the client writes in place of the URL's own pairs of its
    name (a request whose ``query_merge`` is ``set``). ``omitted_if``: the values with which the
    client leaves the entry out. ``params_serializer``: how an array or object the entry may hold
    is written (``axios``: as entries of its own; ``opaque``: not known).
    """

    name: str
    value: str
    source: str
    expr: str | None = None
    replaces: bool = False
    omitted_if: tuple[str, ...] = ()
    params_serializer: str | None = None


@dataclass(frozen=True, slots=True)
class AbsoluteUrl:
    """One concrete URL for the request and the basis that produced it (README §4.3)."""

    url: str
    basis: str
    confidence: str
    target_ids: tuple[str, ...] = ()
    page_url: str | None = None
    condition: str | None = None
    basis_detail: str | None = None
    basis_location: str | dict[str, str | int] | None = None

    @property
    def estimated(self) -> bool:
        return self.basis == ESTIMATED_BASIS


@dataclass(frozen=True, slots=True)
class UrlVariant:
    """One conditional URL form (F-03 §6.2)."""

    id: str
    condition: str
    template: str


@dataclass(frozen=True, slots=True)
class BodyVariant:
    """A body recovered from one caller's argument (F02 §12.3)."""

    text: str
    caller_line: int | None
    caller_column: int | None
    truncated: bool


@dataclass(frozen=True, slots=True)
class RequestBody:
    kind: str
    text: str | None
    source: str
    expr: str | None = None
    variants: tuple[BodyVariant, ...] = ()
    truncated: bool = False


@dataclass(frozen=True, slots=True)
class Placeholder:
    token: str
    expr: str
    reason: str
    hint: str | None = None
    candidates: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class RpcAction:
    action: str
    method: str


@dataclass(frozen=True, slots=True)
class RequestModel:
    """A finding's request, normalized from either metadata source.

    ``urls`` holds the absolute URLs in README §4.3 order; ``template_target`` is the URL text used
    when no absolute URL is selected, with a leading placeholder standing in for an origin the
    analysis did not establish.
    """

    origin: Literal["request_reconstruction", "request_contract"]
    method: str
    method_source: str
    template: str
    template_target: str
    urls: tuple[AbsoluteUrl, ...]
    absolute_total: int
    url_variants: tuple[UrlVariant, ...]
    query: tuple[NamedValue, ...]
    headers: tuple[NamedValue, ...]
    body: RequestBody
    placeholders: tuple[Placeholder, ...]
    options: tuple[tuple[str, str], ...] = ()
    confidence: tuple[tuple[str, str], ...] = ()
    assumptions: tuple[str, ...] = ()
    notes: tuple[str, ...] = ()
    limits: tuple[str, ...] = ()
    rpc_actions: tuple[RpcAction, ...] = ()
    # How the query entries meet the URL's own query (`_with_query`): `append` (axios, fetch,
    # ky) or `set` (ofetch).
    query_merge: Literal["append", "set"] = "append"

    @property
    def tokens(self) -> tuple[str, ...]:
        return tuple(placeholder.token for placeholder in self.placeholders)

    @property
    def generated_headers(self) -> tuple[NamedValue, ...]:
        """Headers the generator adds because the body needs them and the request names none."""
        if any(header.name.lower() == "content-type" for header in self.headers):
            return ()
        content_type = _GENERATED_CONTENT_TYPES.get(self.body.kind)
        if content_type is None or self.body.text is None:
            return ()
        return (NamedValue("Content-Type", content_type, "added_by_generator"),)

    @property
    def overall_confidence(self) -> str:
        """The weakest confidence the request states, or ``unknown`` when it states none."""
        ranked = [
            value for _, value in self.confidence if value in _CONFIDENCE_RANK
        ]
        if not ranked:
            return "unknown"
        return max(ranked, key=lambda value: _CONFIDENCE_RANK[value])


_GENERATED_CONTENT_TYPES: Final[Mapping[str, str]] = {
    "json": "application/json",
    "urlencoded": "application/x-www-form-urlencoded",
    "form": "multipart/form-data",
}


# --------------------------------------------------------------------------- normalization


def _text(value: object) -> str | None:
    return value if type(value) is str else None


def _scalar_text(value: object) -> str | None:
    """A header/query value as text: strings verbatim, JSON scalars in their JSON spelling."""
    if type(value) is str:
        return value
    if type(value) is bool:
        return "true" if value else "false"
    if type(value) in (int, float):
        return json.dumps(value)
    return None


def _string_list(value: object, limit: int) -> tuple[str, ...]:
    if type(value) is not list:
        return ()
    return tuple(dict.fromkeys(item for item in value[:limit] if type(item) is str and item))


def _location(value: object) -> str | dict[str, str | int] | None:
    if type(value) is str and value:
        return value
    if type(value) is not dict:
        return None
    projected: dict[str, str | int] = {}
    for key in sorted(value):
        item = value[key]
        if type(key) is str and (type(item) is str or type(item) is int):
            projected[key] = item
    return projected or None


def absolute_urls_from(value: object) -> list[AbsoluteUrl]:
    """The well-formed entries of a stored ``ResolvedUrl.absolute`` list, in stored order."""
    urls: list[AbsoluteUrl] = []
    if type(value) is not list:
        return urls
    for item in value:
        if type(item) is not dict:
            continue
        url = _text(item.get("url"))
        if not url:
            continue
        urls.append(AbsoluteUrl(
            url=url,
            basis=_text(item.get("basis")) or "unknown",
            confidence=_text(item.get("confidence")) or "low",
            target_ids=_string_list(item.get("target_ids"), 256),
            page_url=_text(item.get("page_url")) or None,
            condition=_text(item.get("condition")) or None,
            basis_detail=_text(item.get("basis_detail")) or None,
            basis_location=_location(item.get("basis_location")),
        ))
    return urls


def order_absolute_urls(urls: Sequence[AbsoluteUrl]) -> tuple[AbsoluteUrl, ...]:
    """README §4.3: basis rank, then page URL, then URL, capped at 16."""
    ranked = sorted(
        urls,
        key=lambda item: (
            _BASIS_RANK.get(item.basis, _UNKNOWN_BASIS_RANK), item.page_url or "", item.url,
        ),
    )
    return tuple(ranked[:_MAX_URLS])


def _named_values(value: object) -> tuple[NamedValue, ...]:
    if type(value) is not list:
        return ()
    values: list[NamedValue] = []
    for item in value[:_MAX_NAMED_VALUES]:
        if type(item) is not dict:
            continue
        name = _text(item.get("name"))
        text = _scalar_text(item.get("value"))
        if not name or text is None:
            continue
        omitted = item.get("omitted_if")
        serializer = item.get("params_serializer")
        values.append(NamedValue(
            name=name, value=text, source=_text(item.get("source")) or "unresolved",
            expr=_text(item.get("expr")) or None, replaces=item.get("replaces") is True,
            omitted_if=tuple(
                word for word in _OMITTED_VALUES if word in omitted
            ) if type(omitted) is list else (),
            params_serializer=serializer
            if type(serializer) is str and serializer in _PARAMS_SERIALIZERS else None,
        ))
    return tuple(values)


def _body_variants(value: object) -> tuple[BodyVariant, ...]:
    if type(value) is not list:
        return ()
    variants: list[BodyVariant] = []
    for item in value[:_MAX_BODY_VARIANTS]:
        if type(item) is not dict:
            continue
        text = _text(item.get("text"))
        if text is None:
            continue
        caller = item.get("caller")
        line = column = None
        if type(caller) is dict:
            line = caller.get("line") if type(caller.get("line")) is int else None
            column = caller.get("column") if type(caller.get("column")) is int else None
        variants.append(BodyVariant(text, line, column, item.get("truncated") is True))
    return tuple(variants)


def _placeholder_entries(value: object) -> list[Placeholder]:
    entries: list[Placeholder] = []
    if type(value) is not list:
        return entries
    for item in value[:_MAX_PLACEHOLDERS]:
        if type(item) is not dict:
            continue
        token = _text(item.get("token"))
        if not token or not _TOKEN_RE.fullmatch(token):
            continue
        entries.append(Placeholder(
            token=token,
            expr=_text(item.get("expr")) or token[2:-2],
            reason=_text(item.get("reason")) or "unresolved",
            hint=_text(item.get("hint")) or None,
            candidates=_string_list(item.get("candidates"), _MAX_CANDIDATES),
        ))
    return entries


def _rpc_actions(metadata: Mapping[str, Any]) -> tuple[RpcAction, ...]:
    value = metadata.get("rpc_actions")
    if type(value) is not list:
        return ()
    actions: list[RpcAction] = []
    for item in value[:_MAX_RPC_ACTIONS]:
        if type(item) is not dict:
            continue
        action, method = _text(item.get("action")), _text(item.get("method"))
        if action and method:
            actions.append(RpcAction(action, method))
    return tuple(dict.fromkeys(actions))


def _merge_placeholders(*groups: Sequence[Placeholder]) -> tuple[Placeholder, ...]:
    merged: dict[str, Placeholder] = {}
    for group in groups:
        for placeholder in group:
            merged.setdefault(placeholder.token, placeholder)
    return tuple(merged.values())[:_MAX_PLACEHOLDERS]


def _undeclared_placeholders(texts: Sequence[str]) -> list[Placeholder]:
    """Placeholders the request text uses without listing them, in order of appearance.

    The producer lists every token it writes; a report edited by hand or by an older producer
    may not. Recovering them keeps a placeholder style from missing a token.
    """
    found: dict[str, Placeholder] = {}
    for text in texts:
        for match in _NAMED_TOKEN_RE.finditer(text):
            token = match.group(0)
            found.setdefault(token, Placeholder(token, token[2:-2], "unresolved"))
    return list(found.values())


def _template_target(template: str) -> tuple[str, tuple[Placeholder, ...]]:
    """The URL text to render when no absolute URL is selected.

    A template that already names its origin -- a scheme, or a leading placeholder such as
    ``{{ue}}`` -- is used as it is. Otherwise the origin the analysis did not establish becomes a
    named placeholder, so the rendered request is visibly incomplete rather than silently
    relative to wherever it is pasted.
    """
    if _SCHEME_RE.match(template) or template.startswith("{{"):
        return template, ()
    if template.startswith("//"):
        return "{{scheme}}:" + template, (
            Placeholder("{{scheme}}", "location.protocol", "page_scheme_unknown"),
        )
    if template.startswith("/"):
        return "{{origin}}" + template, (
            Placeholder("{{origin}}", "location.origin", "page_origin_unknown"),
        )
    return "{{base}}" + template, (
        Placeholder(
            "{{base}}", "document.baseURI", "document_base_unknown",
            hint="the document base URL, ending in /",
        ),
    )


def _has_concrete_authority(url: str) -> bool:
    if not re.match(r"https?://", url, re.IGNORECASE):
        return False
    authority = url.split("://", 1)[1]
    authority = re.split(r"[/?#]", authority, maxsplit=1)[0]
    return bool(authority) and "{{" not in authority and "${" not in authority


def is_absolute_http_url(url: str) -> bool:
    """Whether ``url`` is an http(s) URL with a host the analysis established."""
    return _has_concrete_authority(url)


def _reconstruction_model(
    reconstruction: Mapping[str, Any], metadata: Mapping[str, Any],
) -> RequestModel | None:
    url = reconstruction.get("url")
    if type(url) is not dict:
        return None
    template = _text(url.get("template")) or ""
    urls = absolute_urls_from(url.get("absolute"))
    if not template and not urls:
        return None
    raw_confidence = reconstruction.get("confidence")
    confidence = tuple(
        (key, raw_confidence[key])
        for key in _RECONSTRUCTION_CONFIDENCE_KEYS
        if type(raw_confidence) is dict and type(raw_confidence.get(key)) is str
    )
    if not urls and _has_concrete_authority(template):
        urls.append(AbsoluteUrl(template, "literal", dict(confidence).get("url", "high")))
    if not template:
        template = urls[0].url
    method_value = reconstruction.get("method")
    method, method_source = "GET", "default"
    if type(method_value) is dict:
        method = (_text(method_value.get("value")) or "").strip() or "GET"
        method_source = _text(method_value.get("source")) or "unresolved"
    elif type(method_value) is str and method_value.strip():
        method, method_source = method_value.strip(), "literal"

    url_variants: list[UrlVariant] = []
    raw_variants = url.get("variants")
    if type(raw_variants) is list:
        for item in raw_variants[:_MAX_URL_VARIANTS]:
            if type(item) is dict and _text(item.get("template")) is not None:
                url_variants.append(UrlVariant(
                    _text(item.get("id")) or "", _text(item.get("condition")) or "",
                    item["template"],
                ))

    body_value = reconstruction.get("body")
    body = RequestBody("none", None, "unresolved")
    body_placeholders: list[Placeholder] = []
    if type(body_value) is dict:
        kind = _text(body_value.get("kind")) or "unknown"
        kind = kind if kind in _BODY_KINDS else "unknown"
        text = _text(body_value.get("text"))
        if kind == "none":
            text = None
        elif text is None or (kind == "unknown" and not text):
            text = "{{body}}"
            body_placeholders.append(Placeholder("{{body}}", "body", "body_unresolved"))
        body = RequestBody(
            kind=kind, text=text, source=_text(body_value.get("source")) or "unresolved",
            expr=_text(body_value.get("expr")) or None,
            variants=_body_variants(body_value.get("variants")),
            truncated=body_value.get("truncated") is True,
        )

    part_placeholders: list[Placeholder] = []
    parts = url.get("parts")
    if type(parts) is list:
        for part in parts[:64]:
            if type(part) is dict and part.get("kind") == "placeholder":
                token = _text(part.get("token"))
                if token and _TOKEN_RE.fullmatch(token):
                    part_placeholders.append(Placeholder(
                        token, _text(part.get("expr")) or token[2:-2], "unresolved",
                    ))
    template_target, synthetic = _template_target(template)

    raw_options = reconstruction.get("options")
    options = tuple(
        (key, raw_options[key])
        for key in _OPTION_KEYS
        if type(raw_options) is dict and type(raw_options.get(key)) is str and raw_options[key]
    )
    raw_limits = reconstruction.get("limits")
    limits = [
        key for key in _LIMIT_KEYS if type(raw_limits) is dict and raw_limits.get(key) is True
    ]
    if url.get("variants_truncated") is True:
        limits.append("variants_truncated")
    contract = metadata.get("request_contract")
    notes = _string_list(contract.get("notes"), 32) if type(contract) is dict else ()
    absolute_total = url.get("absolute_total")
    ordered = order_absolute_urls(urls)
    query = _named_values(reconstruction.get("query"))
    headers = _named_values(reconstruction.get("headers"))
    request_texts = [template, *(item.template for item in url_variants)]
    for item in (*query, *headers):
        request_texts += (item.name, item.value)
    if body.text is not None:
        request_texts.append(body.text)
    request_texts.extend(variant.text for variant in body.variants)
    return RequestModel(
        origin="request_reconstruction",
        method=method,
        method_source=method_source,
        template=template,
        template_target=template_target,
        urls=ordered,
        absolute_total=max(
            absolute_total if type(absolute_total) is int else 0, len(urls),
        ),
        url_variants=tuple(url_variants),
        query=query,
        headers=headers,
        body=body,
        placeholders=_merge_placeholders(
            _placeholder_entries(reconstruction.get("placeholders")),
            part_placeholders, body_placeholders, synthetic,
            _undeclared_placeholders(request_texts),
        ),
        options=options,
        confidence=confidence,
        assumptions=_string_list(reconstruction.get("analysis_assumptions"), 32),
        notes=notes,
        limits=tuple(limits),
        rpc_actions=_rpc_actions(metadata),
        query_merge="set" if reconstruction.get("query_merge") == "set" else "append",
    )


class _LegacyTokens:
    """Turn a legacy ``${...}`` segment notation into named ``{{...}}`` placeholders.

    A name is one value wherever it is written. The notation spells every other unknown value
    alike (``${...}``, ``${dynamic}``), so each of those is a placeholder of its own.
    """

    def __init__(self) -> None:
        self.placeholders: list[Placeholder] = []
        self._tokens: set[str] = set()
        self._unnamed = 0
        self._template = ""
        # The template's segments: distance of the segment's start from the text's end -> token.
        self._template_tokens: dict[int, str] = {}

    def placeholder(self, name: str, reason: str) -> str:
        token = "{{" + name + "}}"
        if not _PLACEHOLDER_NAME_RE.fullmatch(name) or (name == "dynamic" and token in self._tokens):
            self._unnamed += 1
            token = "{{expr#" + str(self._unnamed) + "}}"
        if token not in self._tokens:
            self._tokens.add(token)
            self.placeholders.append(Placeholder(token, name or token[2:-2], reason))
        return token

    def convert(self, text: str) -> str:
        return _LEGACY_SEGMENT_RE.sub(
            lambda match: self.placeholder(match.group(1), "legacy_dynamic_segment"), text,
        )

    def convert_template(self, text: str) -> str:
        def token(match: re.Match[str]) -> str:
            given = self.placeholder(match.group(1), "legacy_dynamic_segment")
            self._template_tokens[len(text) - match.start()] = given
            return given

        self._template = text
        return _LEGACY_SEGMENT_RE.sub(token, text)

    def convert_url(self, url: str) -> str:
        """An absolute URL of the template: the segments of the end they share are the same ones."""
        shared = next(
            (count for count, pair in enumerate(zip(reversed(url), reversed(self._template), strict=False))
             if pair[0] != pair[1]),
            min(len(url), len(self._template)),
        )

        def token(match: re.Match[str]) -> str:
            distance = len(url) - match.start()
            given = self._template_tokens.get(distance) if distance <= shared else None
            return given or self.placeholder(match.group(1), "legacy_dynamic_segment")

        return _LEGACY_SEGMENT_RE.sub(token, url)


def _legacy_body(body: object, tokens: _LegacyTokens) -> RequestBody:
    if type(body) is not dict:
        return RequestBody("none", None, "unresolved")
    raw_kind = _text(body.get("kind")) or "none"
    kind = _LEGACY_BODY_KINDS.get(raw_kind, raw_kind)
    kind = kind if kind in _BODY_KINDS else "unknown"
    if kind == "none":
        return RequestBody("none", None, "unresolved")
    preview = _text(body.get("raw_preview"))
    if preview is not None:
        return RequestBody(kind, preview, "literal")
    shape = body.get("shape")
    fields = [
        (key, shape[key]) for key in shape if type(key) is str and key != "__truncated__"
    ] if type(shape) is dict else []
    if kind == "json" and fields:
        members = []
        for key, value_type in fields:
            token = tokens.placeholder(key, f"legacy_body_shape:{value_type}")
            rendered = json.dumps(token, ensure_ascii=False) if value_type == "string" else token
            members.append(json.dumps(key, ensure_ascii=False) + ":" + rendered)
        return RequestBody(kind, "{" + ",".join(members) + "}", "assumed")
    if kind in {"urlencoded", "form"} and fields:
        pairs = [
            f"{key}={tokens.placeholder(key, f'legacy_body_shape:{value_type}')}"
            for key, value_type in fields
        ]
        return RequestBody(kind, "&".join(pairs), "assumed")
    return RequestBody(kind, tokens.placeholder("body", "body_unresolved"), "unresolved")


def model_from_contract(
    contract: Mapping[str, Any], metadata: Mapping[str, Any] | None = None,
) -> RequestModel:
    """Normalize a legacy ``request_contract`` (and any local URL resolution) into the model."""
    metadata = metadata or {}
    tokens = _LegacyTokens()
    method = (_text(contract.get("method")) or "").strip() or "GET"
    template = tokens.convert_template(_text(contract.get("url")) or "")
    headers: list[NamedValue] = []
    raw_headers = contract.get("headers")
    if type(raw_headers) is dict:
        for name, value in list(raw_headers.items())[:_MAX_NAMED_VALUES]:
            text = _scalar_text(value)
            if type(name) is str and name and text is not None:
                headers.append(NamedValue(name, tokens.convert(text), "literal"))
    query: list[NamedValue] = []
    raw_query = contract.get("query_params")
    if type(raw_query) is dict:
        for name, value in list(raw_query.items())[:_MAX_NAMED_VALUES]:
            text = _scalar_text(value)
            if type(name) is not str or not name or text is None:
                continue
            if text in _SHAPE_TYPES:
                query.append(NamedValue(
                    name, tokens.placeholder(name, f"legacy_query_shape:{text}"), "unresolved",
                ))
            else:
                query.append(NamedValue(name, tokens.convert(text), "literal"))
    body = _legacy_body(contract.get("body"), tokens)
    confidence_value = _text(contract.get("confidence"))
    resolution = metadata.get("url_resolution")
    # A local URL resolution written beside a legacy contract spells dynamic segments the
    # legacy way too; its URLs take the same tokens as the contract.
    urls = [
        replace(item, url=tokens.convert_url(item.url))
        for item in (
            absolute_urls_from(resolution.get("absolute")) if type(resolution) is dict else []
        )
    ]
    if not urls and _has_concrete_authority(template):
        urls.append(AbsoluteUrl(template, "literal", confidence_value or "high"))
    if not template and urls:
        template = urls[0].url
    template_target, synthetic = _template_target(template)
    return RequestModel(
        origin="request_contract",
        method=method,
        method_source="literal",
        template=template,
        template_target=template_target,
        urls=order_absolute_urls(urls),
        absolute_total=len(urls),
        url_variants=(),
        query=tuple(query),
        headers=tuple(headers),
        body=body,
        placeholders=_merge_placeholders(tokens.placeholders, synthetic),
        confidence=(("overall", confidence_value),) if confidence_value else (),
        notes=_string_list(contract.get("notes"), 32),
        rpc_actions=_rpc_actions(metadata),
    )


def request_model(finding: Finding) -> RequestModel | None:
    """The finding's request model, or ``None`` when it is not replayable HTTP evidence.

    ``request_reconstruction`` is used when it is present and well formed; the legacy contract
    otherwise. Only findings :func:`is_replayable_http_finding` admits produce a model, so a forged
    request block on a route, WebSocket or decoded clue never becomes replay material.
    """
    if not is_replayable_http_finding(finding):
        return None
    metadata = finding.metadata
    if type(metadata) is not dict:
        return None
    reconstruction = dict.get(metadata, "request_reconstruction")
    if type(reconstruction) is dict:
        model = _reconstruction_model(reconstruction, metadata)
        if model is not None:
            return model
    contract = replayable_http_request_contract(finding)
    if contract is None:
        return None
    return model_from_contract(contract, metadata)


# --------------------------------------------------------------------------- placeholder styles


def styled_token(token: str, style: PlaceholderStyle) -> str:
    if style == "fuzz":
        return "FUZZ"
    if style == "angle":
        inner = token[2:-2] if token.startswith("{{") and token.endswith("}}") else token
        return f"<{inner}>"
    return token


def _style_pattern(tokens: Sequence[str]) -> re.Pattern[str] | None:
    unique = sorted(set(tokens), key=lambda token: (-len(token), token))
    if not unique:
        return None
    return re.compile("|".join(re.escape(token) for token in unique))


def apply_placeholder_style(text: str, tokens: Sequence[str], style: PlaceholderStyle) -> str:
    """Replace each declared placeholder token in plain text with its styled form."""
    pattern = _style_pattern(tokens) if style != "braces" else None
    if pattern is None:
        return text
    return pattern.sub(lambda match: styled_token(match.group(0), style), text)


def _escape_for(fmt: RequestFormat, text: str) -> str:
    """How ``fmt`` spells ``text`` inside one of its quoted strings."""
    if fmt == "curl":
        return text.replace("'", "'\\''")
    if fmt == "fetch":
        return _js(text)[1:-1]
    if fmt == "powershell":
        return _POWERSHELL_QUOTES_RE.sub(lambda match: match.group(0) * 2, text)
    return text


def restyle_rendered(
    text: str, fmt: RequestFormat, tokens: Sequence[str], style: PlaceholderStyle,
) -> str:
    """Restyle an already rendered text -- the algorithm the dashboard runs in the browser.

    ``request.js`` switches placeholder styles by token replacement on the pre-rendered texts.
    Each token is matched in the spelling ``fmt`` gives it inside a quoted string, longest token
    first, and replaced by the styled token in the same spelling. Kept here so the browser
    behaviour has an executable reference that tests compare with :func:`render_request`.
    """
    if style == "braces":
        return text
    for token in sorted(set(tokens), key=lambda value: (-len(value), value)):
        text = text.replace(_escape_for(fmt, token), _escape_for(fmt, styled_token(token, style)))
    return text


# --------------------------------------------------------------------------- rendering helpers


def _js(value: str) -> str:
    """A JavaScript string literal (JSON spelling, as ``JSON.stringify`` writes it)."""
    encoded = json.dumps(value, ensure_ascii=False)
    return _SURROGATE_RE.sub(lambda match: f"\\u{ord(match.group(0)):04x}", encoded)


def shell_quote(value: str) -> str:
    """POSIX single-quote ``value``; the shell passes every byte through unexpanded."""
    return "'" + value.replace("'", "'\\''") + "'"


def _powershell_quote(value: str) -> str:
    return "'" + _POWERSHELL_QUOTES_RE.sub(lambda match: match.group(0) * 2, value) + "'"


def _method_word(method: str, quote_text: Callable[[str], str]) -> str:
    return method if _METHOD_TOKEN_RE.fullmatch(method) else quote_text(method)


def _size(text: str) -> int:
    return len(text.encode("utf-8", "surrogatepass"))


def _mask_tokens(url: str) -> tuple[str, list[str]]:
    found: list[str] = []

    def keep(match: re.Match[str]) -> str:
        found.append(match.group(0))
        return _MASK_OPEN + chr(_MASK_BASE + len(found) - 1) + _MASK_CLOSE

    return _TOKEN_RE.sub(keep, url), found


def _unmask(text: str, found: Sequence[str]) -> str:
    for index, token in enumerate(found):
        text = text.replace(_MASK_OPEN + chr(_MASK_BASE + index) + _MASK_CLOSE, token)
    return text


def _encode_query_part(text: str) -> str:
    """Percent-encode a query component while leaving placeholder tokens intact."""
    pieces: list[str] = []
    position = 0
    for match in _TOKEN_RE.finditer(text):
        pieces.append(quote(text[position:match.start()], safe=_QUERY_SAFE))
        pieces.append(match.group(0))
        position = match.end()
    pieces.append(quote(text[position:], safe=_QUERY_SAFE))
    return "".join(pieces)


def _with_query(
    url: str, query: Sequence[NamedValue], *, merge: Literal["append", "set"] = "append",
    complete: bool = True,
) -> str:
    """The URL with the query entries it does not already carry.

    The entries hold the URL's own pairs as well: each pair of the URL stands for one entry of
    its name (its value there may still be a placeholder the entry has a value for). Entries of a
    name beyond the URL's pairs of that name are appended: axios appends its `params` to the
    URL's query even under a name the URL already has.

    ``merge="set"`` writes the query as ofetch does (ufo `withQuery`): each pair of the URL is
    written in its place as the next entry of its name, as the entry's value if the entry
    `replaces` it and in its own spelling otherwise; a pair no entry stands for is not sent,
    unless the entry list is not ``complete``. The other entries are appended.
    """
    if merge == "set":
        return _set_query(url, query, complete=complete)
    if not query:
        return url
    masked, found = _mask_tokens(url)
    head, hash_mark, fragment = masked.partition("#")
    present: Counter[str] = Counter()
    if "?" in head:
        for pair in head.split("?", 1)[1].split("&"):
            present[_unmask(pair.split("=", 1)[0], found)] += 1
    additions: list[str] = []
    for item in query:
        if present[item.name] > 0:
            present[item.name] -= 1
            continue
        additions.append(f"{_encode_query_part(item.name)}={_encode_query_part(item.value)}")
    if not additions:
        return url
    separator = "" if head.endswith(("?", "&")) else ("&" if "?" in head else "?")
    joined = head + separator + "&".join(additions) + hash_mark + fragment
    return _unmask(joined, found)


def _set_query(url: str, query: Sequence[NamedValue], *, complete: bool) -> str:
    """`_with_query` with ``merge="set"``.

    ufo writes `{...parseQuery(search), ...query}`: a JavaScript object, so the names that are
    array indices come first in ascending order and the others follow in the order they first
    appear (the URL's, then the entries'), every pair of one name together.
    """
    masked, found = _mask_tokens(url)
    head, hash_mark, fragment = masked.partition("#")
    base, question, search = head.partition("?")
    spelled: dict[str, list[str]] = {}
    for pair in search.split("&") if question else ():
        if pair:
            spelled.setdefault(_unmask(pair.split("=", 1)[0], found), []).append(pair)
    entries: dict[str, list[NamedValue]] = {}
    for item in query:
        entries.setdefault(item.name, []).append(item)
    names = list(dict.fromkeys((*spelled, *entries)))
    indices = sorted((index, name) for name in names if (index := _js_array_index(name)) is not None)
    ordered = [name for _, name in indices] + [name for name in names if _js_array_index(name) is None]
    pairs: list[str] = []
    for name in ordered:
        own = spelled.get(name, [])
        items = entries.get(name, [])
        for position, item in enumerate(items):
            # A pair of the URL stands for the entry of its place, in its own spelling unless
            # the entry replaces its value.
            if position < len(own) and not item.replaces:
                pairs.append(own[position])
            else:
                pairs.append(f"{_encode_query_part(item.name)}={_encode_query_part(item.value)}")
        if not complete:
            # A cut entry list may hold entries for the URL's other pairs: they are kept.
            pairs.extend(own[len(items):])
    joined = base + ("?" + "&".join(pairs) if pairs else "") + hash_mark + fragment
    return _unmask(joined, found)


# The array indices of a JavaScript object's keys (`bundleInspector.rules.string_ops.js_array_index`,
# which the reporter does not import): canonical ASCII decimal text below 2**32 - 1.
_ARRAY_INDEX_DIGITS: Final = 10
_ARRAY_INDEX_LIMIT: Final = 2**32 - 1


def _js_array_index(key: str) -> int | None:
    """The array index a query name is as a JavaScript property key, or None."""
    if not 0 < len(key) <= _ARRAY_INDEX_DIGITS or not key.isascii() or not key.isdigit():
        return None
    if len(key) > 1 and key[0] == "0":
        return None
    index = int(key)
    return index if index < _ARRAY_INDEX_LIMIT else None


def request_url(model: RequestModel, *, url: str | None = None) -> str:
    """The URL a rendered request sends to: ``url`` (or the template) with the model's query."""
    return _with_query(
        url if url is not None else model.template_target, model.query, merge=model.query_merge,
        complete="query_truncated" not in model.limits,
    )


def _request_target(url: str) -> tuple[str, str | None]:
    """Split a URL into the HTTP request target and the ``Host`` value.

    A URL with a scheme becomes an origin-form target (path and query) and its authority, minus
    any user information, the ``Host``. A URL whose origin is still a placeholder keeps the whole
    text as an absolute-form target with no ``Host``: the placeholder may stand for an origin
    *and* a base path, so splitting it would drop part of the request.
    """
    masked, found = _mask_tokens(url)
    masked = masked.split("#", 1)[0]
    scheme = _SCHEME_RE.match(masked)
    if not scheme:
        return _unmask(masked, found), None
    rest = masked[scheme.end():]
    cut = re.search(r"[/?]", rest)
    authority = (rest[:cut.start()] if cut else rest).rsplit("@", 1)[-1]
    target = rest[cut.start():] if cut else "/"
    if target.startswith("?"):
        target = "/" + target
    return _unmask(target, found), _unmask(authority, found) or None


def _form_fields(text: str) -> list[tuple[str, str]]:
    """Fields of a multipart body given as a JSON object, a pair list, or ``a=1&b=2`` text."""
    if not text:
        return []
    try:
        parsed = json.loads(text)
    except ValueError:
        parsed = None
    fields: list[tuple[str, str]] = []
    if type(parsed) is dict:
        for key, value in parsed.items():
            fields.append((key, value if type(value) is str else json.dumps(
                value, ensure_ascii=False, separators=(",", ":"),
            )))
        return fields
    if type(parsed) is list and all(
        type(item) is list and len(item) == 2 and all(type(part) is str for part in item)
        for item in parsed
    ):
        return [(item[0], item[1]) for item in parsed]
    for pair in text.split("&"):
        name, _, value = pair.partition("=")
        fields.append((name, value))
    return fields


def _multipart_name(name: str) -> str:
    return name.replace('"', "%22").replace("\r", "%0D").replace("\n", "%0A")


@dataclass(frozen=True, slots=True)
class _Prepared:
    """A model resolved to one URL and one placeholder style, ready for a renderer."""

    method: str
    url: str
    http_target: str
    http_host: str | None
    globoff: bool
    headers: tuple[tuple[str, str], ...]
    generated_content_type: str | None
    body_text: str | None
    form_fields: tuple[tuple[str, str], ...] | None
    options: tuple[tuple[str, str], ...]

    @property
    def content_type(self) -> str | None:
        for name, value in self.headers:
            if name.lower() == "content-type":
                return value
        return self.generated_content_type


def _prepare(
    model: RequestModel, url: str | None, style: PlaceholderStyle,
) -> _Prepared:
    # Every structural decision -- request-target split, multipart fields, curl globbing -- is
    # made on the unstyled text, so a placeholder style changes token spellings and nothing else.
    target = request_url(model, url=url)
    http_target, http_host = _request_target(target)
    tokens = model.tokens

    def styled(text: str) -> str:
        return apply_placeholder_style(text, tokens, style)

    body_text = model.body.text
    form_fields = None
    if model.body.kind == "form" and body_text is not None:
        form_fields = tuple(
            (styled(name), styled(value)) for name, value in _form_fields(body_text)
        )
    generated = model.generated_headers
    return _Prepared(
        method=model.method,
        url=styled(target),
        http_target=styled(http_target),
        http_host=styled(http_host) if http_host is not None else None,
        globoff=any(character in target for character in "{}[]"),
        headers=tuple((styled(item.name), styled(item.value)) for item in model.headers),
        generated_content_type=generated[0].value if generated else None,
        body_text=styled(body_text) if body_text is not None else None,
        form_fields=form_fields,
        options=model.options,
    )


def _render_http(prepared: _Prepared) -> str:
    lines = [f"{prepared.method} {prepared.http_target} HTTP/1.1"]
    host = prepared.http_host
    if host is not None and not any(name.lower() == "host" for name, _ in prepared.headers):
        lines.append(f"Host: {host}")
    lines.extend(f"{name}: {value}" for name, value in prepared.headers)
    body = prepared.body_text
    if prepared.generated_content_type is not None:
        content_type = prepared.generated_content_type
        if prepared.form_fields is not None:
            content_type += f"; boundary={MULTIPART_BOUNDARY}"
        lines.append(f"Content-Type: {content_type}")
    if prepared.form_fields is not None:
        parts = [
            f"--{MULTIPART_BOUNDARY}\n"
            f'Content-Disposition: form-data; name="{_multipart_name(name)}"\n\n{value}\n'
            for name, value in prepared.form_fields
        ]
        body = "".join(parts) + f"--{MULTIPART_BOUNDARY}--\n"
    return "\n".join(lines) + "\n\n" + (body or "")


def _render_curl(prepared: _Prepared) -> str:
    parts = ["curl"]
    if prepared.method != "GET":
        parts += ["-X", _method_word(prepared.method, shell_quote)]
    for name, value in prepared.headers:
        parts += ["-H", shell_quote(f"{name}: {value}")]
    if prepared.generated_content_type is not None and prepared.form_fields is None:
        parts += ["-H", shell_quote(f"Content-Type: {prepared.generated_content_type}")]
    if prepared.form_fields is not None:
        # `--form-string`, not `-F`: `-F` reads a local file for a value starting with `@` or
        # `<`, and the value is text a scanned bundle chose.
        for name, value in prepared.form_fields:
            parts += ["--form-string", shell_quote(f"{name}={value}")]
    elif prepared.body_text is not None:
        parts += ["--data-raw", shell_quote(prepared.body_text)]
    if prepared.globoff:
        # curl's URL globbing would read `{...}` and `[...]` as a set or range.
        parts.append("--globoff")
    parts.append(shell_quote(prepared.url))
    return " ".join(parts)


def _render_fetch(prepared: _Prepared) -> str:
    fields: list[str] = []
    if prepared.method != "GET":
        fields.append(f"method: {_js(prepared.method)}")
    headers = list(prepared.headers)
    if prepared.generated_content_type is not None and prepared.form_fields is None:
        headers.append(("Content-Type", prepared.generated_content_type))
    if headers:
        names = [name.lower() for name, _ in headers]
        if len(set(names)) == len(names):
            members = ", ".join(f"{_js(name)}: {_js(value)}" for name, value in headers)
            rendered = "{" + members + "}"
        else:
            # A repeated header name cannot be an object key twice; a pair list keeps both.
            pairs = ", ".join(f"[{_js(name)}, {_js(value)}]" for name, value in headers)
            rendered = "[" + pairs + "]"
        fields.append(f"headers: {rendered}")
    if prepared.form_fields is not None:
        appends = "".join(
            f" form.append({_js(name)}, {_js(value)});"
            for name, value in prepared.form_fields
        )
        fields.append(f"body: (() => {{ const form = new FormData();{appends} return form; }})()")
    elif prepared.body_text is not None:
        fields.append(f"body: {_js(prepared.body_text)}")
    fields.extend(f"{name}: {_js(value)}" for name, value in prepared.options)
    if fields:
        return f"fetch({_js(prepared.url)}, {{ {', '.join(fields)} }})"
    return f"fetch({_js(prepared.url)})"


def _render_powershell(prepared: _Prepared) -> str:
    parts = [
        "Invoke-WebRequest", "-Method", _method_word(prepared.method, _powershell_quote),
        "-Uri", _powershell_quote(prepared.url),
    ]
    combined: dict[str, tuple[str, list[str]]] = {}
    for name, value in prepared.headers:
        if name.lower() == "content-type":
            continue
        combined.setdefault(name.lower(), (name, []))[1].append(value)
    if combined:
        entries = "; ".join(
            f"{_powershell_quote(name)}={_powershell_quote(', '.join(values))}"
            for name, values in combined.values()
        )
        parts += ["-Headers", "@{" + entries + "}"]
    if prepared.form_fields is not None:
        entries = "; ".join(
            f"{_powershell_quote(name)}={_powershell_quote(value)}"
            for name, value in prepared.form_fields
        )
        parts += ["-Form", "@{" + entries + "}"]
    else:
        if prepared.body_text is not None:
            parts += ["-Body", _powershell_quote(prepared.body_text)]
        if prepared.content_type is not None:
            parts += ["-ContentType", _powershell_quote(prepared.content_type)]
    return " ".join(parts)


_RENDERERS: Final = {
    "http": _render_http,
    "curl": _render_curl,
    "fetch": _render_fetch,
    "powershell": _render_powershell,
}


def _hard_truncate(text: str, limit: int) -> str:
    marker_bytes = _size(TRUNCATION_MARKER)
    encoded = text.encode("utf-8", "surrogatepass")[: max(0, limit - marker_bytes)]
    while encoded:
        try:
            return encoded.decode("utf-8", "surrogatepass") + TRUNCATION_MARKER
        except UnicodeDecodeError:
            encoded = encoded[:-1]
    return TRUNCATION_MARKER


def _body_length(prepared: _Prepared) -> int:
    if prepared.form_fields is not None:
        return sum(len(value) for _, value in prepared.form_fields)
    return len(prepared.body_text or "")


def _cut_body(prepared: _Prepared, keep: int) -> _Prepared:
    """``prepared`` with only the first ``keep`` body characters, marked as truncated.

    A multipart body keeps its fields in order: the field where the budget runs out ends with the
    marker and the fields after it are dropped.
    """
    if prepared.form_fields is None:
        text = (prepared.body_text or "")[:keep] + TRUNCATION_MARKER
        return replace(prepared, body_text=text)
    fields: list[tuple[str, str]] = []
    remaining = keep
    for name, value in prepared.form_fields:
        if len(value) <= remaining:
            fields.append((name, value))
            remaining -= len(value)
            continue
        fields.append((name, value[:remaining] + TRUNCATION_MARKER))
        break
    return replace(prepared, form_fields=tuple(fields))


def render_request(
    model: RequestModel,
    fmt: RequestFormat,
    *,
    url: str | None = None,
    style: PlaceholderStyle = "braces",
    max_bytes: int = MAX_TEXT_BYTES,
) -> str:
    """Render ``model`` in ``fmt`` for ``url`` (the template when ``None``).

    A text larger than ``max_bytes`` keeps the longest body prefix that fits and ends that body
    with :data:`TRUNCATION_MARKER`; a text whose non-body parts alone exceed the bound is cut at
    the bound and ends with the marker.
    """
    render = _RENDERERS[fmt]
    prepared = _prepare(model, url, style)
    text = render(prepared)
    if _size(text) <= max_bytes:
        return text
    length = _body_length(prepared)
    best: str | None = None
    low, high = 0, length - 1
    while low <= high:
        middle = (low + high) // 2
        candidate = render(_cut_body(prepared, middle))
        if _size(candidate) <= max_bytes:
            best, low = candidate, middle + 1
        else:
            high = middle - 1
    return best if best is not None else _hard_truncate(text, max_bytes)


def render_formats(
    model: RequestModel, *, url: str | None = None, style: PlaceholderStyle = "braces",
) -> dict[str, str]:
    return {fmt: render_request(model, fmt, url=url, style=style) for fmt in FORMATS}


def select_url_index(urls: Sequence[AbsoluteUrl], preferred_target_ids: Sequence[str] = ()) -> int:
    """The URL a consumer shows first: ``-1`` means the template.

    The first established (non-estimated) URL attributed to a preferred target wins; without
    one, the first established URL. An estimated base candidate is never selected by default --
    it is a guess the operator chooses deliberately (F02 §11).
    """
    preferred = set(preferred_target_ids)
    established = [index for index, item in enumerate(urls) if not item.estimated]
    if preferred:
        for index in established:
            if preferred.intersection(urls[index].target_ids):
                return index
    return established[0] if established else -1


# --------------------------------------------------------------------------- dashboard fragment


def _location_value(value: str | dict[str, str | int] | None) -> str | dict[str, str | int] | None:
    return dict(value) if type(value) is dict else value


def url_entry(item: AbsoluteUrl) -> dict[str, Any]:
    """An absolute URL as the dashboard view model spells it."""
    entry: dict[str, Any] = {
        "url": item.url, "basis": item.basis, "confidence": item.confidence,
        "target_ids": list(item.target_ids),
    }
    for key in ("page_url", "condition", "basis_detail"):
        value = getattr(item, key)
        if value is not None:
            entry[key] = value
    if item.basis_location is not None:
        entry["basis_location"] = _location_value(item.basis_location)
    return entry


def _request_url_entry(model: RequestModel, item: AbsoluteUrl) -> dict[str, Any]:
    """``url_entry`` plus the URL the request sends to when its query adds parameters."""
    entry = url_entry(item)
    sent = request_url(model, url=item.url)
    if sent != item.url:
        entry["request_url"] = sent
    return entry


def _named_entry(item: NamedValue) -> dict[str, str | bool | list[str]]:
    entry: dict[str, str | bool | list[str]] = {"name": item.name, "value": item.value, "source": item.source}
    if item.expr is not None:
        entry["expr"] = item.expr
    if item.replaces:
        entry["replaces"] = True
    if item.omitted_if:
        entry["omitted_if"] = list(item.omitted_if)
    if item.params_serializer is not None:
        entry["params_serializer"] = item.params_serializer
    return entry


def _placeholder_entry(item: Placeholder) -> dict[str, Any]:
    entry: dict[str, Any] = {"token": item.token, "expr": item.expr, "reason": item.reason}
    if item.hint is not None:
        entry["hint"] = item.hint
    if item.candidates:
        entry["candidates"] = list(item.candidates)
    return entry


def _body_entry(body: RequestBody) -> dict[str, Any]:
    entry: dict[str, Any] = {"kind": body.kind, "source": body.source}
    if body.text is not None:
        entry["text"] = body.text
    if body.expr is not None:
        entry["expr"] = body.expr
    if body.truncated:
        entry["truncated"] = True
    if body.variants:
        entry["variants"] = [
            {
                "text": variant.text,
                "caller": {"line": variant.caller_line, "column": variant.caller_column},
                **({"truncated": True} if variant.truncated else {}),
            }
            for variant in body.variants
        ]
    return entry


def _encoded_size(value: Any) -> int:
    return _size(json.dumps(value, ensure_ascii=False, separators=(",", ":")))


def _shorten(text: str, limit: int) -> str:
    return text if len(text) <= limit else text[:limit] + TRUNCATION_MARKER


def _add_formats(fragment: dict[str, Any], model: RequestModel, size: int) -> bool:
    """Add the rendered texts while the fragment stays within the bound.

    Texts are added one set at a time and the running size is checked after each, so a request
    whose texts cannot fit stops rendering early. On ``False`` the fragment is left without any
    texts.
    """
    targets: list[tuple[dict[str, Any], str, str | None]] = [(fragment, "formats_template", None)]
    for entry, item in zip(fragment["urls"], model.urls, strict=True):
        targets.append((entry, "formats", item.url))
    added: list[tuple[dict[str, Any], str]] = []
    for holder, key, url in targets:
        texts = render_formats(model, url=url)
        # The key, its quotes, the colon and a comma: what the texts add besides themselves.
        size += _encoded_size(texts) + _size(key) + 4
        if size > MAX_FRAGMENT_BYTES:
            return _drop_formats(added)
        holder[key] = texts
        added.append((holder, key))
    return _encoded_size(fragment) <= MAX_FRAGMENT_BYTES or _drop_formats(added)


def _drop_formats(added: Sequence[tuple[dict[str, Any], str]]) -> bool:
    for owner, key in added:
        del owner[key]
    return False


def build_request_fragment(model: RequestModel) -> dict[str, Any]:
    """The view-model ``fragment.request`` for one finding (F02 §15.5).

    Texts are rendered here, in Python, so the in-memory and indexed dashboard builders emit the
    same bytes. A fragment over :data:`MAX_FRAGMENT_BYTES` drops its rendered texts
    (``formats_omitted``); one still over the bound shortens its display values
    (``display_truncated``); a last resort keeps only the method, template and the URLs that fit
    (``details_omitted``). The report JSON always holds the complete request.
    """
    fragment: dict[str, Any] = {
        "source": model.origin,
        "method": model.method,
        "method_source": model.method_source,
        "template": model.template,
        "urls": [_request_url_entry(model, item) for item in model.urls],
        "placeholders": [_placeholder_entry(item) for item in model.placeholders],
    }
    # The URL sent when no absolute URL is selected: the template with an unestablished origin
    # named as a placeholder and the query appended.
    template_url = request_url(model)
    if template_url != model.template:
        fragment["template_request_url"] = template_url
    if model.absolute_total > len(model.urls):
        fragment["absolute_total"] = model.absolute_total
    if model.url_variants:
        fragment["variants"] = [
            {"id": item.id, "condition": item.condition, "template": item.template}
            for item in model.url_variants
        ]
    if model.query:
        fragment["query"] = [_named_entry(item) for item in model.query]
    if model.headers:
        fragment["headers"] = [_named_entry(item) for item in model.headers]
    if model.generated_headers:
        fragment["added_by_generator"] = [_named_entry(item) for item in model.generated_headers]
    fragment["body"] = _body_entry(model.body)
    for key, values in (("confidence", model.confidence), ("options", model.options)):
        if values:
            fragment[key] = dict(values)
    for key, items in (
        ("assumptions", model.assumptions), ("notes", model.notes), ("limits", model.limits),
    ):
        if items:
            fragment[key] = list(items)
    if model.rpc_actions:
        fragment["rpc_actions"] = [
            {"action": item.action, "method": item.method} for item in model.rpc_actions
        ]
    size = _encoded_size(fragment)
    if size <= MAX_FRAGMENT_BYTES and _add_formats(fragment, model, size):
        return fragment

    fragment["formats_omitted"] = True
    if _encoded_size(fragment) <= MAX_FRAGMENT_BYTES:
        return fragment

    fragment["display_truncated"] = True
    body = fragment["body"]
    if "text" in body:
        body["text"] = _shorten(body["text"], 8192)
    for variant in body.get("variants", ()):
        variant["text"] = _shorten(variant["text"], 1024)
    for key in ("query", "headers"):
        for entry in fragment.get(key, ()):
            entry["value"] = _shorten(entry["value"], 1024)
    if _encoded_size(fragment) <= MAX_FRAGMENT_BYTES:
        return fragment

    minimal: dict[str, Any] = {
        "source": model.origin,
        "method": _shorten(model.method, 64),
        "method_source": model.method_source,
        "template": _shorten(model.template, 4096),
        "urls": [],
        "placeholders": [],
        "formats_omitted": True,
        "details_omitted": True,
    }
    for item in model.urls:
        entry = url_entry(item)
        minimal["urls"].append(entry)
        if _encoded_size(minimal) > MAX_FRAGMENT_BYTES:
            minimal["urls"].pop()
            break
    return minimal


def request_fragment(finding: Finding) -> dict[str, Any] | None:
    model = request_model(finding)
    return build_request_fragment(model) if model is not None else None


# --------------------------------------------------------------------------- compatibility API


def build_curl(contract: dict) -> str:
    """The curl command for a legacy request contract (kept for existing callers)."""
    model = model_from_contract(contract)
    index = select_url_index(model.urls)
    return render_request(model, "curl", url=model.urls[index].url if index >= 0 else None)


def build_fetch(contract: dict) -> str:
    """The fetch call for a legacy request contract (kept for existing callers)."""
    model = model_from_contract(contract)
    index = select_url_index(model.urls)
    return render_request(model, "fetch", url=model.urls[index].url if index >= 0 else None)


def iter_endpoint_contracts(report: Report) -> Iterator[tuple[Finding, dict[str, Any]]]:
    for finding in report.findings:
        contract = replayable_http_request_contract(finding)
        if contract is not None:
            yield finding, contract


def iter_endpoint_requests(report: Report) -> Iterator[tuple[Finding, RequestModel]]:
    """Every replayable finding with its normalized request model, in report order."""
    for finding in report.findings:
        model = request_model(finding)
        if model is not None:
            yield finding, model


__all__ = [
    "ESTABLISHED_METHODS",
    "ESTIMATED_BASIS",
    "FORMATS",
    "MAX_FRAGMENT_BYTES",
    "MAX_TEXT_BYTES",
    "MULTIPART_BOUNDARY",
    "PLACEHOLDER_STYLES",
    "TRUNCATION_MARKER",
    "AbsoluteUrl",
    "BodyVariant",
    "NamedValue",
    "Placeholder",
    "PlaceholderStyle",
    "RequestBody",
    "RequestFormat",
    "RequestModel",
    "RpcAction",
    "UrlVariant",
    "absolute_urls_from",
    "apply_placeholder_style",
    "build_curl",
    "build_fetch",
    "build_request_fragment",
    "is_absolute_http_url",
    "iter_endpoint_contracts",
    "iter_endpoint_requests",
    "model_from_contract",
    "order_absolute_urls",
    "render_formats",
    "render_request",
    "request_fragment",
    "request_model",
    "request_url",
    "restyle_rendered",
    "select_url_index",
    "shell_quote",
    "styled_token",
    "url_entry",
]
