"""Evidence to verdicts: family maximum, noisy-OR between families, exclusive slots.

All arithmetic is exact, so the result does not depend on the order of the evidence.
"""

from __future__ import annotations

from collections.abc import Collection, Iterable, Mapping, Sequence
from dataclasses import dataclass, replace
from fractions import Fraction

# Only one product of a layer can be true in these slots.
EXCLUSIVE_SLOTS = frozenset({"cdn", "web_server", "app_server"})
REPORTED = 250
CLAIMED = Fraction(1, 2)


@dataclass(frozen=True)
class Item:
    """One product supported by one piece of evidence."""

    product: str
    layer: str
    slot: str
    family: str
    weight: int
    kind: str
    verified: bool = True
    fact: str = ""  # what was observed; empty when it cannot be compared
    source: str = ""  # evidence identifier


@dataclass(frozen=True)
class Verdict:
    score: int
    level: str | None
    support: Fraction
    families: tuple[str, ...]
    sources: tuple[str, ...]
    notes: tuple[str, ...] = ()


def support(items: Iterable[Item]) -> Fraction:
    """How strongly the evidence of one product speaks for it, before any competitor."""
    best: dict[str, int] = {}
    declared = True
    for item in items:
        best[item.family] = max(best.get(item.family, 0), item.weight)
        declared = declared and item.kind == "declared"
    rest = Fraction(1)
    for weight in best.values():
        rest *= 1 - Fraction(weight, 1000)
    limit = 700 if declared else 900 if len(best) == 1 else 990
    return min(1 - rest, Fraction(limit, 1000))


def combine(supports: Mapping[str, Fraction]) -> dict[str, Fraction]:
    """Scores of products of which at most one is true."""
    def others(skipped: str | None) -> Fraction:
        rest = Fraction(1)
        for name, value in supports.items():
            if name != skipped:
                rest *= 1 - value
        return rest

    raw = {name: value * others(name) for name, value in supports.items()}
    total = sum(raw.values(), Fraction(0)) + others(None)
    return {name: value / total for name, value in raw.items()}


def strongest_rival(supports: Mapping[str, Fraction], product: str) -> Fraction:
    return max((value for name, value in supports.items() if name != product), default=Fraction(0))


def level_of(score: int, items: Collection[Item], rival: Fraction) -> str | None:
    families = {item.family for item in items}
    if (score >= 950 and len(families) >= 2 and rival < Fraction(1, 10)
            and any(item.kind in {"behaviour", "external"} for item in items)):
        level = "confirmed"
    elif score >= 800 and len(families) >= 2 and rival < Fraction(1, 4):
        level = "high"
    else:
        return "medium" if score >= 500 else "low" if score >= REPORTED else None
    # Signatures that only other tools vouch for never go further.
    return level if any(item.verified for item in items) else "medium"


def _covered(groups: Mapping[str, Sequence[Item]]) -> set[str]:
    """Products that a stronger competitor explains completely: they add nothing but conflict."""
    facts = {name: {item.fact for item in items} for name, items in groups.items()}
    strength = {name: support(items) for name, items in groups.items()}
    return {
        name for name in groups if "" not in facts[name] and any(
            strength[name] < strength[other] and facts[name] <= facts[other] for other in groups)
    }


def _by_product(items: Iterable[Item]) -> dict[str, list[Item]]:
    groups: dict[str, list[Item]] = {}
    for item in items:
        groups.setdefault(item.product, []).append(item)
    return groups


def _place_web_servers(items: list[Item], family_of: Mapping[str, Sequence[str]]) -> list[Item]:
    """`front` is what the end of the connection shows, `origin` what the content shows. They are two
    servers only when each side is known by more than its name; otherwise all of it is one server."""
    def is_web_server(item: Item) -> bool:
        return item.slot == "web_server" and item.layer in {"front", "origin"}

    def related(one: str, other: str) -> bool:
        return one == other or other in family_of.get(one, ()) or one in family_of.get(other, ())

    covered = _covered(_by_product(filter(is_web_server, items)))
    proven = [item for item in items if item.kind != "declared" and not (
        is_web_server(item) and item.product in covered)]
    front = {item.product for item in proven if item.layer == "front"}
    origin = {item.product for item in proven if item.layer == "origin" and item.slot == "web_server"}
    behind = {
        name for name in origin
        if front and not any(related(name, other) for other in front)
    }
    single = "origin" if any(item.layer == "edge" and item.slot == "cdn" for item in items) else "front"
    return [
        item if not is_web_server(item) else replace(
            item, layer="origin" if item.product in behind else "front" if behind else single)
        for item in items
    ]


def _give_to_forks(items: list[Item], family_of: Mapping[str, Sequence[str]]) -> list[Item]:
    """A fork inherits the evidence of its base; the base does not compete with it."""
    present = {(item.layer, item.product) for item in items}
    result = []
    for item in items:
        forks = [fork for fork in family_of.get(item.product, ()) if (item.layer, fork) in present]
        result.extend([replace(item, product=fork) for fork in forks] or [item])
    return result


def _place_cdns(items: list[Item], outermost: str | None) -> tuple[list[Item], set[str]]:
    """Of several CDNs only the outermost stays at the edge, and only if the order is known."""
    groups = _by_product(item for item in items if item.layer == "edge" and item.slot == "cdn")
    inner = set(groups) - _covered(groups) - {outermost}
    if outermost not in groups or not inner:
        return items, set()
    return [
        replace(item, layer="front") if item.layer == "edge" and item.product in inner else item for item in items
    ], inner


def _repeating_a_lie(
    result: Mapping[tuple[str, str], Verdict], items: Iterable[Item],
) -> dict[tuple[str, str], Verdict]:
    """Verdicts that rest only on what a server claimed against its own behaviour: whoever invents
    the name of the server invents the system it runs on as well."""
    groups: dict[tuple[str, str], list[Item]] = {}
    for item in items:
        groups.setdefault((item.layer, item.product), []).append(item)
    claims = {
        item.fact for key, verdict in result.items() if "declared_contradicted" in verdict.notes for item in groups[key]
    } - {""}
    return {
        key: replace(verdict, level="low", notes=(*verdict.notes, "declared_contradicted"))
        for key, verdict in result.items()
        if verdict.level is not None and "declared_contradicted" not in verdict.notes
        and all(item.fact in claims for item in groups[key])
    }


def fuse(
    items: Iterable[Item], family_of: Mapping[str, Sequence[str]] | None = None, outermost_cdn: str | None = None,
) -> dict[tuple[str, str], Verdict]:
    """Verdicts per layer and product; a verdict without a level is not reported."""
    family_of = family_of or {}
    arranged = _give_to_forks(_place_web_servers(list(set(items)), family_of), family_of)
    arranged, moved = _place_cdns(arranged, outermost_cdn)
    slots: dict[tuple[str, str], list[Item]] = {}
    for item in arranged:
        slots.setdefault((item.layer, item.slot), []).append(item)
    layered = {layer for layer, slot in slots if slot in {"cdn", "web_server", "reverse_proxy", "load_balancer"}}
    has_cdn = ("edge", "cdn") in slots
    result: dict[tuple[str, str], Verdict] = {}
    for (layer, slot), members in sorted(slots.items()):
        groups = _by_product(members)
        exclusive = slot in EXCLUSIVE_SLOTS
        if exclusive:
            covered = _covered(groups)
            groups = {name: group for name, group in groups.items() if name not in covered}
        supports = {name: support(group) for name, group in groups.items()}
        scores = combine(supports) if exclusive else supports
        for product, value in scores.items():
            group = groups[product]
            declared_only = all(item.kind == "declared" for item in group)
            score = int(value * 1000)
            level = level_of(score, group, strongest_rival(supports, product) if exclusive else Fraction(0))
            notes = []
            if exclusive and declared_only and any(
                    scores[other] > value and any(item.kind == "behaviour" for item in groups[other])
                    for other in groups):
                # What a server claims against its own behaviour is always shown, never as more than low.
                notes.append("declared_contradicted")
                level = "low"
            elif level is None and supports[product] >= CLAIMED:
                level = "low"  # three strong rivals push each other below the limit
            if (declared_only and slot == "web_server" and has_cdn) or (layer == "front" and product in moved):
                notes.append("layer_uncertain")
            if (level is not None and layer == "origin" and {"edge", "front"} <= layered
                    and slot == "web_server" and all(item.kind == "behaviour" for item in group)):
                level = "low"  # a third layer known by its behaviour alone is wrong half of the time
            result[(layer, product)] = Verdict(
                score, level, supports[product], tuple(sorted({item.family for item in group})),
                tuple(sorted({item.source for item in group if item.source})), tuple(notes),
            )
    return result | _repeating_a_lie(result, arranged)
