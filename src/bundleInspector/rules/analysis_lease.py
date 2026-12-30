"""One verification of a file's syntax tree for all rules that read it.

Facts derived from a tree (`detectors.public_config`: which strings the source binds, the
source-bound IR view) are only given to a rule after the tree was verified against its source, and
every request verifies it again, because a caller could have changed the tree in between. While the
rule engine runs its own rules over one file nobody else holds the tree and no rule writes to it, so
the first verification stands for that run: a lease. Without a lease (a rule registered by other
code takes part, or a detector is called directly) each request verifies as before.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable, Iterator
from contextlib import contextmanager
from typing import Any, Final, TypeVar, cast

from bundleInspector.rules.base import AnalysisContext, BaseRule
from bundleInspector.storage.models import IntermediateRepresentation

_ATTRIBUTE: Final = "_analysis_lease"
_OWN_PACKAGE: Final = __name__.split(".", 1)[0] + "."
_Value = TypeVar("_Value")


class AnalysisLease:
    """The verified facts of one tree, source and context while its rules run."""

    __slots__ = ("_ast", "_context", "_file", "_ir", "_source", "active", "at_end", "facts")

    def __init__(self, ir: IntermediateRepresentation, context: AnalysisContext) -> None:
        self._ir = ir
        self._context = context
        self._ast = ir.raw_ast
        self._source = context.source_content
        self._file = _file(ir, context)
        self.active = True
        self.facts: dict[str, object] = {}
        #: Called when the lease ends: drops what was cached under a name only the lease knows.
        self.at_end: dict[str, Callable[[], object]] = {}

    def covers(self, ir: object, context: object) -> bool:
        return (
            self.active and ir is self._ir and context is self._context
            and self._ir.raw_ast is self._ast and self._context.source_content is self._source
            and self._file == _file(self._ir, self._context)
        )

    def fact(self, name: str, compute: Callable[[], _Value]) -> _Value:
        """The value of ``name``, computed on the first request."""
        if name not in self.facts:
            self.facts[name] = compute()
        return cast(_Value, self.facts[name])


def _file(ir: IntermediateRepresentation, context: AnalysisContext) -> tuple[object, ...]:
    return ir.file_url, ir.file_hash, ir.partial, context.file_url, context.file_hash


def active_lease(ir: object, context: object) -> AnalysisLease | None:
    """The lease ``context`` holds on ``ir``, its tree and its source; None without one."""
    lease = getattr(context, "__dict__", {}).get(_ATTRIBUTE)
    return lease if type(lease) is AnalysisLease and lease.covers(ir, context) else None


@contextmanager
def analysis_lease(
    ir: IntermediateRepresentation, context: AnalysisContext, rules: Iterable[BaseRule],
) -> Iterator[None]:
    """Hold a lease for the block when every rule is one of this package; nothing otherwise."""
    if (
        type(ir) is not IntermediateRepresentation or type(context) is not AnalysisContext
        or active_lease(ir, context) is not None
        or not all(type(rule).__module__.startswith(_OWN_PACKAGE) for rule in rules)
    ):
        yield
        return
    backing: dict[str, Any] = context.__dict__
    previous = backing.get(_ATTRIBUTE)
    lease = backing[_ATTRIBUTE] = AnalysisLease(ir, context)
    try:
        yield
    finally:
        lease.active = False
        lease.facts.clear()
        for drop in lease.at_end.values():
            drop()
        lease.at_end.clear()
        if previous is None:
            backing.pop(_ATTRIBUTE, None)
        else:
            backing[_ATTRIBUTE] = previous


__all__ = ["AnalysisLease", "active_lease", "analysis_lease"]
