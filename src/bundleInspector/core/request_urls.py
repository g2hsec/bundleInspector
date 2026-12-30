"""Absolute request URLs: a finding's URL resolved in every page its asset ran in (F02-8).

An endpoint is written as the code wrote it (``/api/x``, ``x``, ``//h/x`` or a location
expression); where the request goes depends on the document that executed the script. This
module turns the asset's discovery paths into the pages it ran in (`execution_pages`) and
records, per finding, the absolute URLs those pages produce (`absolutize_findings`), ordered by
the basis ranking of README §4.3. ``extracted_value`` never changes, so deduplication and corpus
expectations keep their keys.

Where the URLs go: ``metadata.request_reconstruction.url`` when the finding carries a request
reconstruction, otherwise ``metadata.url_resolution`` (created for an ``api_endpoint`` whose value
resolved). Entries another producer recorded (a literal, static binding, module export, member
path, client configuration or base candidate) are kept; the page-derived entries are recomputed.
"""

from __future__ import annotations

import copy
import re
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass
from itertools import islice
from types import MappingProxyType
from typing import Any, Literal

from bundleInspector.core.url_program import evaluate_url, location_parts, resolve_document_url
from bundleInspector.storage.models import AssetProvenance, Finding, JSAsset, LoadMethod, Report

# README §4.2/§4.3: at most 16 absolute URLs per finding; `absolute_total` keeps the full count.
MAX_ABSOLUTE_URLS = 16
# F03 §6.2: a location expression keeps at most 8 conditional variants (`V1`..`V8`).
_MAX_VARIANTS = 8

BASIS_RANK: Mapping[str, int] = MappingProxyType({
    "literal": 1,
    "static_binding": 2,
    "module_export": 3,
    "member_path": 4,
    "client_config": 5,
    "page_location": 6,
    "page_relative": 7,
    "worker_relative": 8,
    "user_base_url": 9,
    "base_candidate": 10,
})
# The bases this module derives from execution pages; a recomputation replaces exactly these.
_PAGE_BASES = frozenset({"page_location", "page_relative", "worker_relative", "user_base_url"})
_CONFIDENCE_ORDER = {"high": 0, "medium": 1, "low": 2}
_SCHEME = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*:")
_HTTP_SCHEME = re.compile(r"^https?:", re.IGNORECASE)
# `/x` (but not `//h` or `/\h`, which name a host): the result depends only on the base's origin.
_ORIGIN_RELATIVE = re.compile(r"^/(?![/\\])")
# A URL whose path names a script, a JSON document (a build manifest) or a source map is a
# resource, never a document a script ran in: the build-manifest collector records the manifest
# itself as a reference's load context, and a dynamic import's initiator is the importing script.
_RESOURCE_SUFFIXES = (".js", ".mjs", ".cjs", ".json", ".map")

PageBasis = Literal["page_relative", "worker_relative", "user_base_url"]
PageConfidence = Literal["high", "medium"]
_PAGE_BASIS_NAMES: Mapping[str, PageBasis] = MappingProxyType({
    "page_relative": "page_relative", "worker_relative": "worker_relative", "user_base_url": "user_base_url",
})
_PAGE_CONFIDENCE_NAMES: Mapping[str, PageConfidence] = MappingProxyType({"high": "high", "medium": "medium"})


@dataclass(frozen=True, slots=True)
class ExecutionPage:
    """One context an asset executed in.

    ``page_url`` is the executing document's URL (for a worker, the worker script URL): the
    ``location`` a location expression reads. ``base_url`` is what relative request URLs resolve
    against: the document's base URL (``<base href>``) when recorded, else the page URL.
    ``basis`` names that source: ``page_relative`` (a document that loaded the asset),
    ``worker_relative`` (a worker script) or ``user_base_url`` (``analyze --base-url``).
    """

    page_url: str
    base_url: str
    origin: str
    basis: PageBasis
    confidence: PageConfidence
    target_ids: tuple[str, ...] = ()


def _origin(url: str) -> str | None:
    parts = location_parts(url) if url else None
    return parts["origin"] if parts is not None else None


def _is_document(url: str) -> bool:
    """Whether ``url`` can be a document an asset ran in: HTTP(S) and not a resource file."""
    parts = location_parts(url) if url else None
    return parts is not None and not parts["pathname"].lower().endswith(_RESOURCE_SUFFIXES)


def _page(
    page_url: str, base_url: str, basis: PageBasis, confidence: PageConfidence,
    target_ids_of: Callable[[str], Iterable[str]] | None,
) -> ExecutionPage | None:
    origin = _origin(base_url)
    if origin is None or _origin(page_url) is None:
        return None
    return ExecutionPage(
        page_url=page_url,
        base_url=base_url,
        origin=origin,
        basis=basis,
        confidence=confidence,
        target_ids=tuple(sorted(set(target_ids_of(page_url)))) if target_ids_of else (),
    )


def execution_pages(
    asset: JSAsset,
    *,
    fallback_page_urls: Sequence[str] = (),
    target_ids_of: Callable[[str], Iterable[str]] | None = None,
) -> tuple[ExecutionPage, ...]:
    """The pages ``asset`` ran in, derived from its discovery paths (F02 §13.2).

    * A path loaded as a worker (`LoadMethod.WORKER`) runs in the worker's own global scope: its
      page is the worker script (the asset's response URL), basis ``worker_relative``, ``high``.
    * Any other path runs in a document: its ``load_context`` (``high``), or failing that its
      ``initiator`` (``medium``). Only HTTP(S) URLs that do not name a script, JSON or source-map
      file are pages (a build manifest is not where its chunks run). The document's recorded
      base URL (`AssetProvenance.document_base_url`) is the resolution base when present.
    * Without either, each of ``fallback_page_urls`` (a multi-target scan's final URLs for the
      target, F-01) is a page with ``medium`` confidence.

    ``target_ids_of`` maps a page URL to the scan targets it belongs to (F-01); pages carry no
    target ids without it. The result is ordered by basis, then page URL.
    """
    documents: dict[str, tuple[PageConfidence, str]] = {}
    worker = False
    primary = AssetProvenance(
        url=asset.url,
        initiator=asset.initiator,
        load_context=asset.load_context,
        method=asset.load_method,
    )
    for entry in (*asset.provenance, primary):
        if entry.method is LoadMethod.WORKER:
            worker = True
            continue
        confidence: PageConfidence
        if _is_document(entry.load_context):
            page_url, confidence = entry.load_context, "high"
        elif _is_document(entry.initiator):
            page_url, confidence = entry.initiator, "medium"
        else:
            continue
        base = entry.document_base_url if _origin(entry.document_base_url) is not None else ""
        known = documents.get(page_url)
        if known is not None:
            known_confidence, known_base = known
            if known_confidence == "high":
                confidence = "high"
            if known_base and (not base or known_base < base):
                base = known_base
        documents[page_url] = (confidence, base)
    pages: list[ExecutionPage] = []
    for page_url, (confidence, base) in documents.items():
        page = _page(page_url, base or page_url, "page_relative", confidence, target_ids_of)
        if page is not None:
            pages.append(page)
    if worker:
        page = _page(asset.url, asset.url, "worker_relative", "high", target_ids_of)
        if page is not None:
            pages.append(page)
    if not pages:
        for page_url in fallback_page_urls:
            page = _page(page_url, page_url, "page_relative", "medium", target_ids_of)
            if page is not None and page not in pages:
                pages.append(page)
    return tuple(sorted(pages, key=lambda item: (BASIS_RANK[item.basis], item.page_url)))


def execution_page_json(page: ExecutionPage) -> dict[str, str]:
    """JSON form of a page for cross-asset summaries kept in checkpoints (target ids are not kept)."""
    return {
        "page_url": page.page_url,
        "base_url": page.base_url,
        "basis": page.basis,
        "confidence": page.confidence,
    }


def execution_page_from_json(data: object) -> ExecutionPage:
    """The page :func:`execution_page_json` wrote; ``ValueError`` for anything else."""
    if not isinstance(data, dict):
        raise ValueError("malformed page")
    page_url, base_url = data.get("page_url"), data.get("base_url")
    if not isinstance(page_url, str) or not isinstance(base_url, str):
        raise ValueError("malformed page URL")
    basis = _PAGE_BASIS_NAMES.get(str(data.get("basis")))
    confidence = _PAGE_CONFIDENCE_NAMES.get(str(data.get("confidence")))
    if basis is None or confidence is None:
        raise ValueError("malformed page basis")
    page = _page(page_url, base_url, basis, confidence, None)
    if page is None:
        raise ValueError("page is not an http(s) URL")
    return page


def user_base_pages(base_url: str | None) -> tuple[ExecutionPage, ...]:
    """The page a local ``analyze --base-url URL`` names (basis ``user_base_url``, ``medium``)."""
    page = _page(base_url, base_url, "user_base_url", "medium", None) if base_url else None
    return (page,) if page is not None else ()


def absolutize_findings(findings: Iterable[Finding], pages: Sequence[ExecutionPage]) -> None:
    """Record each finding's absolute URLs in ``pages`` (in place; README §4.2/§4.3).

    * A finding with a location program (``url_resolution.program`` or the reconstruction's
      ``url.program``, F03 §7) is evaluated per page: basis ``page_location`` in a document,
      ``worker_relative`` in a worker, ``user_base_url`` for ``--base-url``; ``condition`` names
      the variant whose branch choices the page took.
    * An ``api_endpoint`` whose URL is literal text resolves against each page's base URL with
      WHATWG rules: an absolute URL is basis ``literal``; anything else takes the page's basis.
      A URL with an unresolved placeholder is not concretized here.

    Without pages nothing changes: a value is never concretized against a guessed page.
    """
    if not pages:
        return
    cache: dict[tuple[str, str], str | None] = {}
    for finding in findings:
        _absolutize(finding, pages, cache)


def absolutize_from_target_pages(
    report: Report, final_urls: Mapping[str, Sequence[str]],
) -> None:
    """F02 §13.2 multi-target fallback: resolve against each target's final URLs (in place).

    A merged multi-target report's finding whose asset names no page it ran in (no document
    ``load_context`` / ``initiator`` and no worker load, so its sub-job recorded no absolute URL)
    resolves in the final URLs of the targets it belongs to instead: basis ``page_relative`` (or
    ``page_location`` for a location program), confidence ``medium``, each entry naming the target
    whose page produced it. A finding that already lists any absolute URL is left alone, so a URL
    a recorded page produced is never replaced by a fallback one. This is the ``page_url_fallback``
    hook `merge_reports` calls before finalizing the report.
    """
    pages_by_target: dict[str, tuple[ExecutionPage, ...]] = {}
    for target_id, urls in final_urls.items():
        built: list[ExecutionPage] = []
        owner: tuple[str, ...] = (target_id,)

        def target_of(_url: str, owner: tuple[str, ...] = owner) -> tuple[str, ...]:
            return owner

        for url in dict.fromkeys(urls):
            if not _is_document(url):
                continue
            page = _page(url, url, "page_relative", "medium", target_of)
            if page is not None:
                built.append(page)
        pages_by_target[target_id] = tuple(built)
    has_pages: dict[str, bool] = {}
    for asset in report.assets:
        has_pages[asset.url] = has_pages.get(asset.url, False) or bool(execution_pages(asset))
    groups: dict[tuple[str, ...], list[Finding]] = {}
    for finding in report.findings:
        target_ids = tuple(sorted(set(finding.target_ids)))
        if (
            not target_ids
            or has_pages.get(finding.evidence.file_url, False)
            or _lists_absolute(finding)
        ):
            continue
        groups.setdefault(target_ids, []).append(finding)
    for target_ids, findings in groups.items():
        pages = sorted(
            (page for tid in target_ids for page in pages_by_target.get(tid, ())),
            key=lambda item: (BASIS_RANK[item.basis], item.page_url, item.target_ids),
        )
        absolutize_findings(findings, pages)


def _lists_absolute(finding: Finding) -> bool:
    """Whether any URL container of ``finding`` already lists an absolute URL."""
    metadata = finding.metadata
    reconstruction = metadata.get("request_reconstruction")
    holders = (
        reconstruction.get("url") if isinstance(reconstruction, dict) else None,
        metadata.get("url_resolution"),
    )
    return any(
        isinstance(holder, dict)
        and isinstance(holder.get("absolute"), list)
        and bool(holder["absolute"])
        for holder in holders
    )


def _absolutize(
    finding: Finding, pages: Sequence[ExecutionPage], cache: dict[tuple[str, str], str | None],
) -> None:
    metadata = finding.metadata
    reconstruction = metadata.get("request_reconstruction")
    container = reconstruction.get("url") if isinstance(reconstruction, dict) else None
    if not isinstance(container, dict):
        container = None
    resolution = metadata.get("url_resolution")
    if not isinstance(resolution, dict):
        resolution = None
    program_holder = next(
        (
            holder
            for holder in (container, resolution)
            if holder is not None and isinstance(holder.get("program"), dict)
        ),
        None,
    )
    if program_holder is not None:
        computed = _program_urls(program_holder, pages)
    elif finding.value_type == "api_endpoint":
        value = _literal_reference(finding, container)
        if value is None:
            return
        computed = _reference_urls(value, pages, cache)
        if container is None and resolution is None:
            if not computed:
                return
            resolution = {
                "template": value,
                "parts": [{"kind": "literal", "text": value}],
                "resolution": "exact" if _HTTP_SCHEME.match(value) else "page_relative",
                "variants": [],
                "variants_truncated": False,
                "absolute": [],
                "absolute_total": 0,
            }
            metadata["url_resolution"] = resolution
    else:
        return
    # A request the location lane re-templated keeps the same URL in both containers (F-03 §8.2,
    # README §4.2); both list the same absolute URLs.
    for target in (container, resolution):
        if target is not None:
            _store(target, copy.deepcopy(computed))


def _literal_reference(finding: Finding, container: dict[str, Any] | None) -> str | None:
    """The request URL as literal text, or ``None`` when a part of it is not known."""
    if container is not None:
        parts = container.get("parts")
        if isinstance(parts, list) and parts:
            texts: list[str] = []
            for part in parts:
                if not isinstance(part, dict) or part.get("kind") != "literal":
                    return _proven_relative_reference(finding, container)
                text = part.get("text")
                if not isinstance(text, str):
                    return None
                texts.append(text)
            return "".join(texts)
        template = container.get("template")
        return template if isinstance(template, str) and "{{" not in template else None
    return _plain_reference(finding.extracted_value)


def _plain_reference(value: object) -> str | None:
    if not isinstance(value, str) or not value or "{" in value or "}" in value:
        return None
    return value


def _proven_relative_reference(finding: Finding, container: dict[str, Any]) -> str | None:
    """A page-relative request URL whose template names the bindings it was resolved through.

    A finding an earlier version stored (a resumed checkpoint) keeps a resolved binding's name
    (``{{p}}`` for ``const p = "/api/x"``), so its parts are not all literal although the URL is
    known; the reconstruction now writes the value. The stored reconstruction then
    states ``page_relative``, and the URL it resolved is the detector's proven request URL, the
    request contract's ``url``; a URL with an unresolved part keeps its ``${...}`` there.
    """
    if container.get("resolution") != "page_relative":
        return None
    contract = finding.metadata.get("request_contract")
    return _plain_reference(contract.get("url")) if isinstance(contract, dict) else None


def _resolved(
    value: str, key: str, base: str, cache: dict[tuple[str, str], str | None],
) -> str | None:
    if (value, key) not in cache:
        cache[value, key] = resolve_document_url(value, base)
    return cache[value, key]


def _reference_urls(
    value: str, pages: Sequence[ExecutionPage], cache: dict[tuple[str, str], str | None],
) -> list[dict[str, Any]]:
    if _HTTP_SCHEME.match(value):
        url = _resolved(value, "", pages[0].base_url, cache)
        if url is None:
            return []
        return [{
            "url": url,
            "basis": "literal",
            "confidence": "high",
            "target_ids": sorted({target for page in pages for target in page.target_ids}),
        }]
    if _SCHEME.match(value):
        return []
    entries: list[dict[str, Any]] = []
    for page in pages:
        if _ORIGIN_RELATIVE.match(value):
            url = _resolved(value, page.origin, page.origin + "/", cache)
        else:
            url = _resolved(value, page.base_url, page.base_url, cache)
        if url is not None:
            entries.append(_page_entry(url, page.basis, page))
    return _merge_pages(entries)


def _program_urls(holder: dict[str, Any], pages: Sequence[ExecutionPage]) -> list[dict[str, Any]]:
    program = holder["program"]
    variant_ids = {
        variant.get("id")
        for variant in holder.get("variants") or ()
        if isinstance(variant, dict)
    }
    branches = list(islice(_variant_branches(program), _MAX_VARIANTS))
    entries: list[dict[str, Any]] = []
    for page in pages:
        selected: list[bool] = []
        url = evaluate_url(program, page.page_url, branches=selected)
        if url is None:
            continue
        basis = "page_location" if page.basis == "page_relative" else page.basis
        entry = _page_entry(url, basis, page)
        for index, choices in enumerate(branches, 1):
            variant_id = f"V{index}"
            if choices and list(choices) == selected and variant_id in variant_ids:
                entry["condition"] = variant_id
                break
        entries.append(entry)
    return _merge_pages(entries)


def _variant_branches(node: Any) -> Iterator[tuple[bool, ...]]:
    """Each variant's branch choices, in the variant order of F03 §6.2 (`V1`, `V2`, ...).

    A conditional yields its ``then`` variants before its ``else`` variants; a concatenation
    combines its items' variants left to right, keeping the first nine combinations as the
    variant enumeration does. Evaluating a program records its choices in the same order.
    """
    if not isinstance(node, dict):
        yield ()
        return
    op = node.get("op")
    if op == "cond":
        for key, truth in (("then", True), ("else", False)):
            for rest in _variant_branches(node.get(key)):
                yield (truth, *rest)
    elif op == "concat" and isinstance(node.get("items"), list):
        rows: list[tuple[bool, ...]] = [()]
        for item in node["items"]:
            parts = list(islice(_variant_branches(item), _MAX_VARIANTS + 1))
            rows = list(
                islice((left + right for left in rows for right in parts), _MAX_VARIANTS + 1)
            )
        yield from rows
    else:
        yield ()


def _page_entry(url: str, basis: str, page: ExecutionPage) -> dict[str, Any]:
    return {
        "url": url,
        "basis": basis,
        "page_url": page.page_url,
        "confidence": page.confidence,
        "target_ids": list(page.target_ids),
    }


def _merge_pages(entries: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """One entry per distinct URL (and variant): the best-ranked, most confident page's.

    Pages that produce the same URL do not repeat it; the entry names the representative page
    (best basis, then confidence, then smallest page URL) and every page's target ids.
    """
    merged: dict[tuple[str, str], dict[str, Any]] = {}
    targets: dict[tuple[str, str], set[str]] = {}
    for entry in sorted(entries, key=_page_preference):
        key = (entry["url"], entry.get("condition", ""))
        targets.setdefault(key, set()).update(entry["target_ids"])
        merged.setdefault(key, entry)
    for key, entry in merged.items():
        entry["target_ids"] = sorted(targets[key])
    return list(merged.values())


def _page_preference(entry: dict[str, Any]) -> tuple[int, int, str]:
    return (
        BASIS_RANK.get(entry["basis"], len(BASIS_RANK) + 1),
        _CONFIDENCE_ORDER.get(entry["confidence"], len(_CONFIDENCE_ORDER)),
        entry.get("page_url", ""),
    )


def _absolute_order(entry: dict[str, Any]) -> tuple[int, str, str]:
    basis = entry.get("basis")
    page_url = entry.get("page_url")
    url = entry.get("url")
    return (
        BASIS_RANK.get(basis, len(BASIS_RANK) + 1) if isinstance(basis, str) else len(BASIS_RANK) + 1,
        page_url if isinstance(page_url, str) else "",
        url if isinstance(url, str) else "",
    )


def _store(target: dict[str, Any], computed: list[dict[str, Any]]) -> None:
    """Replace the page-derived entries of ``target["absolute"]`` with ``computed``.

    Entries of other bases are kept; one that names how a URL was resolved also stands for the
    ``literal`` entry of the same URL. The list holds the first `MAX_ABSOLUTE_URLS` entries in
    README §4.3 order (basis rank, then page URL, then URL); ``absolute_total`` counts all of
    them, including entries another producer counted but did not list.
    """
    previous = target.get("absolute")
    previous = previous if isinstance(previous, list) else []
    kept = [
        entry
        for entry in previous
        if isinstance(entry, dict) and entry.get("basis") not in _PAGE_BASES
    ]
    unlisted = 0
    previous_total = target.get("absolute_total")
    if len(kept) == len(previous) and type(previous_total) is int:
        unlisted = max(0, previous_total - len(previous))
    established = {
        entry.get("url"): entry for entry in kept
        if entry.get("basis") not in {"literal", "base_candidate"} and "condition" not in entry
    }
    unique: dict[tuple[Any, ...], dict[str, Any]] = {}
    for entry in (*kept, *computed):
        proven = established.get(entry.get("url")) if entry.get("basis") == "literal" else None
        if proven is not None:
            # The text of the URL is known because of how it was resolved: one entry says so.
            proven["target_ids"] = sorted({*(proven.get("target_ids") or []), *(entry.get("target_ids") or [])})
            continue
        key = (entry.get("basis"), entry.get("url"), entry.get("page_url"), entry.get("condition"))
        unique.setdefault(key, entry)
    ordered = sorted(unique.values(), key=_absolute_order)
    target["absolute"] = ordered[:MAX_ABSOLUTE_URLS]
    target["absolute_total"] = len(ordered) + unlisted
