"""Signatures against one response, and stored facts to evidence.

Matching happens while a response is observed: a stored value may be only the shape of the real one,
and the conditions of a signature are about one response, not about everything an origin ever sent.
"""

from __future__ import annotations

import hashlib
from collections.abc import Collection, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

from bundleInspector.config import SERVER_PROBE_GROUPS
from bundleInspector.core.server_info.catalog import (
    PROBE_FIELDS,
    SEARCH_FIELDS,
    Catalog,
    Conditions,
    Matcher,
    Signature,
)
from bundleInspector.core.server_info.facts import BODY_KINDS, ServerFact
from bundleInspector.core.server_info.page_facts import KEY_SEPARATOR
from bundleInspector.core.server_info.response_facts import REMAPPED_SERVER, comparable
from bundleInspector.storage.models import ServerEvidence, ServerSupport

_HASHES = ("sha256", "md5", "mmh3")
MAX_NAME_CHARS = 253


@dataclass
class ResponseView:
    """One response while it is being observed. Its raw values live here only."""

    status: int | None = None
    values: dict[str, list[str]] = field(default_factory=dict)  # catalogue field -> raw values
    header_names: Sequence[str] = ()  # as spelled; empty unless the response came over HTTP/1.x
    decoded: Mapping[str, Sequence[tuple[str, bool]]] = field(default_factory=dict)  # field -> decoder results
    body_length: int | None = None
    _folded: dict[str, str] = field(default_factory=dict)

    def folded(self, value: str) -> str:
        """``value`` in lower case; a body is asked for by many signatures."""
        if len(value) < 512:
            return value.lower()
        found = self._folded.get(value)
        if found is None:
            found = self._folded[value] = value.lower()
        return found


def _search(matcher: Matcher, field_name: str, value: str, view: ResponseView) -> str | None:
    literal, ignore_case = matcher.literal
    if literal and (literal.lower() not in view.folded(value) if ignore_case else literal not in value):
        return None
    pattern = matcher.pattern
    found = (pattern.search if field_name.partition(":")[0] in SEARCH_FIELDS else pattern.fullmatch)(value)
    return None if found is None else found.group()


def _hash_agrees(wanted: Mapping[str, Sequence[str]], value: str) -> bool:
    """The strongest hash both sides have decides alone."""
    have = dict(part.split(":", 1) for part in value.split(";") if ":" in part)
    for name in _HASHES:
        if wanted[name] and name in have:
            return have[name] in wanted[name]
    return False


def _settings_agree(data: Mapping[str, Any], value: str) -> bool:
    listed, _, rest = value.partition(";")
    sent = [(part.partition("=")[0], part.partition("=")[2]) for part in listed.split(",") if "=" in part]
    wanted = [(str(number), None if amount is None else str(amount)) for number, amount in data["settings"]]
    amounts = dict(sent)
    if any(number not in amounts or amount not in (None, amounts[number]) for number, amount in wanted):
        return False
    numbers = [number for number, _ in wanted]
    if data["only"] and set(amounts) != set(numbers):
        return False
    if data["ordered"] and [number for number, _ in sent if number in numbers] != numbers:
        return False
    return data["window_update"] is None or rest == f"wu={data['window_update']}"


def _spelled(data: Mapping[str, Sequence[str]], names: Sequence[str]) -> bool:
    if not names:
        return False
    if "*" in data["lower"] and any(name != name.lower() for name in names):
        return False
    return set(data["title"]) <= set(names) and set(data["lower"]) - {"*"} <= set(names)


def _one(matcher: Matcher, field_name: str, value: str, view: ResponseView, catalog: Catalog) -> str | None:
    """The part of ``value`` that agrees with a single comparison; ``None`` when nothing does."""
    kind, data = matcher.type, matcher.data
    if kind == "regex":
        return _search(matcher, field_name, value, view)
    if kind in {"exact", "exact_ci", "prefix_ci", "contains_ci"}:
        wanted = data["value"]
        if kind == "exact":
            return value if value == wanted else None
        folded, wanted = view.folded(value), wanted.lower()
        agrees = {"exact_ci": folded == wanted, "prefix_ci": folded.startswith(wanted)}.get(kind, wanted in folded)
        return (value if kind == "exact_ci" else data["value"]) if agrees else None
    agrees = (
        value == data["result"] if kind == "ordered_names"
        # The spelling belongs to the response, not to one of its names.
        else value == "" and _spelled(data, view.header_names) if kind == "name_case"
        else value.split(KEY_SEPARATOR) == list(data["keys"]) if kind == "key_order"
        else _hash_agrees(data, value) if kind == "icon_hash"
        else catalog.in_range(data["set"], value) if kind == "ip_range"
        else f".{value.lower().rstrip('.')}".endswith("." + data["suffix"].lower().strip(".")) if kind == "dns_suffix"
        else _settings_agree(data, value) if kind == "settings"
        else False
    )
    return value if agrees else None


def _decoded(matcher: Matcher, field_name: str, view: ResponseView) -> bool:
    return any(name == matcher.data["name"] and (size or not matcher.data["size"])
               for name, size in view.decoded.get(field_name, ()))


def compare(matcher: Matcher, field_name: str, value: str, view: ResponseView, catalog: Catalog) -> str | None:
    """Text of ``value`` that satisfies ``matcher``. Nested matches may look at other fields."""
    if matcher.type in {"all_of", "any_of"}:
        results = (
            compare(part, field_name, value, view, catalog) if part.field is None
            else holds(part.field, part, view, catalog) for part in matcher.parts
        )
        if matcher.type == "any_of":
            return next((found for found in results if found is not None), None)
        found_all = []
        for found in results:
            if found is None:
                return None
            found_all.append(found)
        return found_all[0]
    if matcher.type == "decoder":
        return value if _decoded(matcher, field_name, view) else None
    for piece in comparable(field_name, value):
        found = _one(matcher, field_name, piece, view, catalog)
        if found is not None:
            return found
    return None


def holds(field_name: str, matcher: Matcher | None, view: ResponseView, catalog: Catalog) -> str | None:
    """Whether any value of the field in this response agrees; ``None`` as matcher asks for presence."""
    values = view.values.get(field_name, ())
    if matcher is None:
        return next(iter(values), None) if values else None
    if matcher.type == "name_case":
        return "" if _spelled(matcher.data, view.header_names) else None
    if matcher.type == "decoder":
        return "" if _decoded(matcher, field_name, view) else None
    return next((
        found for value in values if (found := compare(matcher, field_name, value, view, catalog)) is not None
    ), None)


def _closeness(matcher: Matcher, field_name: str, value: str, view: ResponseView, catalog: Catalog) -> int:
    """How closely a matcher describes a DNS name or an address: a name or a pattern before a suffix or
    a range, and a long suffix before a short one. ``s3.amazonaws.com`` also ends in ``amazonaws.com``."""
    return max((
        len(part.data["suffix"]) if part.type == "dns_suffix" else 0 if part.type == "ip_range"
        else MAX_NAME_CHARS for part in matcher.walk()
        if not part.parts and _one(part, field_name, value, view, catalog) is not None
    ), default=0)


def conditions_hold(conditions: Conditions, view: ResponseView, catalog: Catalog) -> bool:
    if conditions.statuses and view.status not in conditions.statuses:
        return False
    if conditions.status_classes and (view.status is None or view.status // 100 not in conditions.status_classes):
        return False
    if conditions.max_body_bytes is not None and (
            view.body_length is None or view.body_length > conditions.max_body_bytes):
        return False
    return all(holds(name, matcher, view, catalog) is not None for name, matcher in conditions.present) and all(
        holds(name, matcher, view, catalog) is None for name, matcher in conditions.absent)


def matched_groups(signature: Signature, field_name: str, value: str) -> dict[str, str]:
    """Named groups of the first pattern of a signature that agrees with ``value``."""
    find = "search" if field_name.partition(":")[0] in SEARCH_FIELDS else "fullmatch"
    for matcher in signature.matcher.walk():
        if matcher.type != "regex" or matcher.field not in (None, field_name):
            continue
        for piece in comparable(field_name, value):
            found = getattr(matcher.pattern, find)(piece)
            if found is not None:
                return {name: text or "" for name, text in found.groupdict().items()}
    return {}


def matching_signatures(
    view: ResponseView, field_name: str, value: str, catalog: Catalog, *, body: bool = False,
) -> dict[str, str]:
    """Signatures of a field that hold for one value, with the text that agreed.

    ``body`` chooses between the signatures that need the body and the ones that do not, so that a
    response observed in two steps is not matched twice.
    """
    found: dict[str, str] = {}
    ranks: dict[str, int] = {}
    for signature in catalog.by_field.get(field_name, ()):
        if signature.needs_body != body or not conditions_hold(signature.conditions, view, catalog):
            continue
        text = compare(signature.matcher, field_name, value, view, catalog)
        if text is not None:
            found[signature.id] = text
            if field_name == "address" or field_name.startswith("dns:"):
                ranks[signature.id] = _closeness(signature.matcher, field_name, value, view, catalog)
    closest = max(ranks.values(), default=0)
    return {name: text for name, text in found.items() if ranks.get(name, closest) == closest}


# --- facts to evidence -------------------------------------------------------------------------


def implied_supports(signature: Signature, catalog: Catalog) -> list[tuple[str, str, int]]:
    """Direct supports plus the products they imply, two steps deep, at the implied product's own
    layer. What a script in a browser shows (`client`) implies nothing about the server."""
    supports = list(signature.supports)
    named = {product for product, _, _ in supports}
    for product, layer, weight in signature.supports:
        step: Iterable[str] = (product,)
        for _ in range(2):
            step = [name for parent in step for name in catalog.products[parent].implies]
            for name in step:
                own = catalog.products[name].layer
                if name not in named and not (layer == "client" and own not in {"client", "service"}):
                    named.add(name)
                    supports.append((name, own, weight))
    return supports


def _from_content(fact: ServerFact, signature: Signature) -> bool:
    """Whether the evidence comes from the server that made the content, not from the one in front.
    A proxy passes a method on, a known one and an invented one."""
    return signature.family in {"validator", "byterange"} or fact.field in {REMAPPED_SERVER, "allow"} or (
        fact.field.startswith("method:")) or (
        fact.kind in BODY_KINDS and not fact.front_status)


def is_joint(signature: Signature) -> bool:
    """Whether a signature compares the answers to several probes with each other."""
    asked = [part.field for part in signature.matcher.walk() if part.field]
    for name, matcher in (*signature.conditions.present, *signature.conditions.absent):
        asked += [name, *(part.field for part in matcher.walk() if part.field)] if matcher is not None else [name]
    return any(name.partition(":")[0] in PROBE_FIELDS for name in asked)


def probe_matches(
    view: ResponseView, field_name: str, value: str, catalog: Catalog,
) -> dict[str, str]:
    """Signatures of a probe result that the one answer in ``view`` decides."""
    view.values[field_name] = [value]
    return {
        name: text for body in (False, True)
        for name, text in matching_signatures(view, field_name, value, catalog, body=body).items()
        if not is_joint(catalog.signatures[name])
    }


def joint_signatures(facts: Iterable[ServerFact], catalog: Catalog) -> dict[tuple[str, str], tuple[str, ...]]:
    """Signatures that several probe results of one origin satisfy together. Every probe uses a
    connection of its own, so no single answer shows them."""
    view = ResponseView()
    probes = [fact for fact in facts if fact.kind == "probe"]
    for fact in probes:
        view.values.setdefault(fact.field, []).append(fact.value)
    return {
        (fact.field, fact.value): tuple(
            signature.id for signature in catalog.by_field.get(fact.field, ())
            if is_joint(signature) and conditions_hold(signature.conditions, view, catalog)
            and compare(signature.matcher, fact.field, fact.value, view, catalog) is not None
        ) for fact in probes
    }


def probe_of(lanes: Collection[str]) -> str | None:
    """The probe group whose requests alone showed something; ``None`` when the scan saw it anyway."""
    groups = [lane.removeprefix("probe_") for lane in lanes if lane.startswith("probe_")]
    if len(groups) != len(lanes):
        return None
    return next((group for group in SERVER_PROBE_GROUPS if group in groups), None)


def evidence_of(
    fact: ServerFact, identifiers: Iterable[str], catalog: Catalog,
) -> list[ServerEvidence]:
    """Evidence of the signatures recorded with a fact; identifiers that no longer exist are ignored."""
    evidence = []
    probe = probe_of(fact.lanes)
    for identifier in identifiers:
        signature = catalog.signatures.get(identifier)
        if signature is None:
            continue
        if signature.matcher.type == "decoder" and signature.matcher.data["min_files"] > 1 and not fact.several_urls:
            continue
        supports = []
        for product, layer, weight in implied_supports(signature, catalog):
            if signature.family == "byterange" and fact.front_status:
                layer = "edge"  # a shared cache cut its own copy into ranges
            elif layer == "front" and catalog.products[product].slot == "web_server" and _from_content(fact, signature):
                layer = "origin"
            # A blocked response says nothing about the server behind it, except for the product that
            # made the page.
            if not fact.block_page or layer == "edge" or signature.family == "block_page":
                supports.append(ServerSupport.model_validate(
                    {"product_id": product, "layer": layer, "weight": weight}))
        if signature.supports and not supports:
            continue
        # A probe result carries its catalogue field; every other name says what it was read from.
        name = fact.field if fact.kind == "probe" else f"{fact.kind}:{fact.field}" if fact.field else fact.kind
        value = fact.value
        if signature.matcher.type == "ip_range":
            value = f"{signature.matcher.data['set']} {catalog.ranges[signature.matcher.data['set']].retrieved}"
        identity = "|".join((fact.origin, signature.id, name, value))
        evidence.append(ServerEvidence.model_validate({
            "id": "e-" + hashlib.sha256(identity.encode("utf-8")).hexdigest()[:12],
            "signature_id": signature.id, "family": signature.family, "kind": signature.kind,
            "lanes": sorted(fact.lanes), "field": name, "value": value, "truncated": fact.truncated,
            "url": fact.sample_url, "status": fact.sample_status, "count": fact.count, "supports": supports,
            "source": "passive" if probe is None else "active", "probe": probe,
        }))
    return evidence
