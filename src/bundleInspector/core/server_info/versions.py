"""Versions as half-open intervals: ``1.24`` is everything from 1.24 up to, not including, 1.25."""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass

_NUMBER = re.compile(r"\d{1,9}(?:\.\d{1,9}){0,5}", re.ASCII)
_KIND_ORDER = {"behaviour": 0, "external": 0, "artefact": 1, "declared": 2}

Version = tuple[int, ...]


@dataclass(frozen=True)
class VersionClaim:
    """What one piece of evidence says about a version."""

    kind: str
    weight: int
    signature: str
    text: str = ""
    minimum: str | None = None
    maximum_exclusive: str | None = None


@dataclass(frozen=True)
class VersionResult:
    text: str
    minimum: str | None
    maximum_exclusive: str | None
    basis: str
    contradicted: bool


def parse_version(text: str) -> Version | None:
    """The numeric start; a distribution suffix such as ``-1ubuntu4.6`` is not compared."""
    found = _NUMBER.match(text.lstrip("vV"))
    return tuple(int(part) for part in found.group().split(".")) if found else None


def _trim(version: Version) -> Version:
    """``1.24.0`` equals ``1.24``."""
    while len(version) > 1 and version[-1] == 0:
        version = version[:-1]
    return version


def _text(version: Version | None) -> str | None:
    return None if version is None else ".".join(map(str, version))


def _bounds(claim: VersionClaim) -> tuple[Version, Version | None] | None:
    if claim.text:
        version = parse_version(claim.text)
        return None if version is None else (version, (*version[:-1], version[-1] + 1))
    lower = parse_version(claim.minimum) if claim.minimum else (0,)
    upper = parse_version(claim.maximum_exclusive) if claim.maximum_exclusive else None
    return None if lower is None else (lower, upper)


def resolve_version(claims: Iterable[VersionClaim]) -> VersionResult | None:
    """Intersect what is known, the hardest to forge first; a claim that leaves nothing contradicts."""
    lower: Version = (0,)
    upper: Version | None = None
    accepted: list[VersionClaim] = []
    contradicted = False
    for claim in sorted(set(claims), key=lambda c: (_KIND_ORDER[c.kind], -c.weight, c.signature, c.text)):
        bounds = _bounds(claim)
        if bounds is None:
            continue
        low = max(lower, bounds[0], key=_trim)
        high = bounds[1] if upper is None else upper if bounds[1] is None else min(upper, bounds[1], key=_trim)
        if high is not None and _trim(low) >= _trim(high):
            contradicted = True
            continue
        lower, upper = low, high
        accepted.append(claim)
    if not accepted:
        return None
    # A version seen in behaviour is a limit, never the exact version.
    named = [claim for claim in accepted if claim.text and _KIND_ORDER[claim.kind]]
    best = max(named, key=lambda claim: len(parse_version(claim.text) or ()), default=None)
    return VersionResult(
        text=best.text if best else "", minimum=_text(lower) if lower != (0,) else None,
        maximum_exclusive=_text(upper), basis=(best or accepted[0]).kind, contradicted=contradicted,
    )
