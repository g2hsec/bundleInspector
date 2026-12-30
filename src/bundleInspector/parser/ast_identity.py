"""Identity of a parsed syntax tree at C speed.

``js_string_codec.canonical_ast_structural_digest`` names a tree by content, but walks it in Python:
seconds for the three quarters of a million containers of half a megabyte of minified script. This
module answers the two questions the analysis asks again and again without that walk:

* `tree_structural_digest`: the canonical digest itself, byte for byte, of a plain tree (no
  container used twice), which is what a parser returns;
* `remember_parsed_tree` / `parsed_tree`: whether a tree is, unchanged, one that a parser of this
  process built from a known source text. Parsing that text again would only build it again.

A tree is recognized by the SHA-256 of its exact state (types, values, container order, shared
containers), streamed by the C pickler without running any code of the tree.
"""

from __future__ import annotations

import hashlib
import pickle
import threading
from collections import OrderedDict
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any, Final, Literal

#: Trees remembered by one process: a few files are analyzed at a time, each with its sources.
_MAX_PARSED_TREES: Final = 1024
_FLUSH_PIECES: Final = 65_536
_INT_LIMIT: Final = 1 << 62


class _TreeRefused(pickle.PicklingError):
    """The tree holds something other than exact built-in containers and scalars."""


class _TreePickler(pickle.Pickler):
    def reducer_override(self, value: Any) -> Any:
        raise _TreeRefused


class _Sink:
    __slots__ = ("write",)

    def __init__(self, write: Callable[[bytes], object]) -> None:
        self.write = write


def exact_tree_digest(ast: object, without: str) -> bytes | None:
    """SHA-256 of a tree's exact state, leaving out the root field ``without``; None if it has none.

    Equal digests mean equal trees. A tree with a foreign object, nested too deeply or changing
    meanwhile has none.
    """
    if type(ast) is not dict:
        return None
    digest = hashlib.sha256()
    try:
        root = {key: value for key, value in ast.items() if key != without}
        _TreePickler(_Sink(digest.update), protocol=5, fix_imports=False).dump(root)
    except (pickle.PicklingError, MemoryError, OverflowError, RecursionError, RuntimeError, TypeError, ValueError):
        return None
    return digest.digest()


@dataclass(frozen=True, slots=True)
class ParsedTree:
    """What the parser of this process built: from which source, with which grammar hint, and the
    tree's canonical digest."""

    source_sha256: str
    language_hint: str | None
    structural_sha256: str
    structural_work: int


_parsed: OrderedDict[bytes, ParsedTree] = OrderedDict()
_parsed_lock = threading.Lock()


def remember_parsed_tree(ast: dict[str, Any], tree: ParsedTree, *, seal: str) -> None:
    """Record a tree the parser just built (``seal``: the root field that holds its digest).

    Only the parser calls this, for the trees it returns: anybody can seal a tree of their own.
    """
    digest = exact_tree_digest(ast, seal)
    if digest is None:
        return
    with _parsed_lock:
        _parsed[digest] = tree
        _parsed.move_to_end(digest)
        while len(_parsed) > _MAX_PARSED_TREES:
            _parsed.popitem(last=False)


def parsed_tree(ast: object, *, seal: str) -> ParsedTree | None:
    """The record of ``ast`` if it is exactly what a parser of this process built."""
    if not _parsed or type(ast) is not dict or type(ast.get(seal)) is not str:
        return None
    digest = exact_tree_digest(ast, seal)
    if digest is None:
        return None
    with _parsed_lock:
        return _parsed.get(digest)


def _position(value: object, seen_add: Callable[[int], None]) -> str | None:
    """``{line, column}`` of exact non-negative ints, encoded."""
    if type(value) is not dict or len(value) != 2:
        return None
    line, column = value.get("line"), value.get("column")
    if type(line) is not int or type(column) is not int or not (0 <= line < _INT_LIMIT and 0 <= column < _INT_LIMIT):
        return None
    seen_add(id(value))
    return f"D2{{K6:columnZ{column};K4:lineZ{line};}}"


def tree_structural_digest(
    ast: object, *, max_work: int | None, seal: str,
) -> tuple[str, int, int] | Literal["work_cap"] | None:
    """``(sha256, work, nodes)`` exactly as the canonical walk computes them for a plain tree.

    ``nodes`` counts the dictionaries with a string ``type``. ``"work_cap"`` above ``max_work``
    units. None when the canonical walk has to decide itself: a container used twice or inside
    itself, or anything but exact built-ins.

    Four of the five containers of a node are its position (``loc`` with ``start`` and ``end``, and
    ``range``); they are written in one step. The rest is a depth-first walk whose stack holds
    finished text and the containers still to be written.
    """
    if type(ast) is not dict:
        return None
    limit = _INT_LIMIT if max_work is None else max_work
    digest = hashlib.sha256()
    seen: set[int] = set()
    seen_add = seen.add
    count = work = nodes = 0
    # Field name -> its text and work (one unit, and one per 64 bytes).
    names: dict[str, tuple[str, int]] = {}
    # The fields of a node shape in canonical order.
    orders: dict[tuple[str, ...], list[str]] = {}
    pieces: list[str] = []
    stack: list[Any] = [ast]
    try:
        while stack:
            current = stack.pop()
            kind = type(current)
            if kind is str:
                pieces.append(current)
                if len(pieces) >= _FLUSH_PIECES:
                    digest.update("".join(pieces).encode("utf-8", "surrogatepass"))
                    pieces.clear()
                continue
            identity = id(current)
            if identity in seen:
                return None
            seen_add(identity)
            count += 1
            work += 1
            if work > limit:
                return "work_cap"
            segments: list[Any] = []
            if kind is dict:
                shape = tuple(current)
                order = orders.get(shape)
                if order is None:
                    if not all(type(name) is str for name in shape):
                        return None
                    order = sorted(shape)
                    if len(orders) < 4096:
                        orders[shape] = order
                if current is ast and seal in current:
                    order = [name for name in order if name != seal]
                text = f"D{len(order)}{{"
                for name in order:
                    known = names.get(name)
                    if known is None:
                        size = len(name.encode("utf-8", "surrogatepass"))
                        known = f"K{size}:{name}", 1 + size // 64
                        if len(names) < 4096:
                            names[name] = known
                    text += known[0]
                    work += known[1]
                    value = current[name]
                    value_kind = type(value)
                    if value_kind is str:
                        size = len(value) if value.isascii() else len(value.encode("utf-8", "surrogatepass"))
                        text += f"S{size}:{value}"
                        work += 1 + size // 64
                        if name == "type":
                            nodes += 1
                    elif value_kind is dict or value_kind is list:
                        if name == "loc" and value_kind is dict and len(value) == 2:
                            start = _position(value.get("start"), seen_add)
                            end = _position(value.get("end"), seen_add)
                            if start is not None and end is not None:
                                seen_add(id(value))
                                count += 3
                                text += f"D2{{K3:end{end}K5:start{start}}}"
                                work += 13
                                continue
                            if start is not None or end is not None:
                                return None
                        elif name == "range" and value_kind is list and len(value) == 2:
                            first, last = value
                            if (
                                type(first) is int and type(last) is int
                                and 0 <= first < _INT_LIMIT and 0 <= last < _INT_LIMIT
                            ):
                                seen_add(id(value))
                                count += 1
                                text += f"L2[I0;Z{first};I1;Z{last};]"
                                work += 3
                                continue
                        segments.append(text)
                        segments.append(value)
                        text = ""
                    elif value is None:
                        text += "N;"
                        work += 1
                    elif value_kind is bool:
                        text += "B1;" if value else "B0;"
                        work += 1
                    elif value_kind is int or value_kind is float:
                        shown = repr(value)
                        text += f"{'Z' if value_kind is int else 'F'}{shown};"
                        work += 1 + len(shown) // 64
                    else:
                        return None
                segments.append(text + "}")
            elif kind is list:
                text = f"L{len(current)}["
                for index, value in enumerate(current):
                    text += f"I{index};"
                    value_kind = type(value)
                    if value_kind is dict or value_kind is list:
                        segments.append(text)
                        segments.append(value)
                        text = ""
                    elif value_kind is str:
                        size = len(value) if value.isascii() else len(value.encode("utf-8", "surrogatepass"))
                        text += f"S{size}:{value}"
                        work += 1 + size // 64
                    elif value is None:
                        text += "N;"
                        work += 1
                    elif value_kind is bool:
                        text += "B1;" if value else "B0;"
                        work += 1
                    elif value_kind is int or value_kind is float:
                        shown = repr(value)
                        text += f"{'Z' if value_kind is int else 'F'}{shown};"
                        work += 1 + len(shown) // 64
                    else:
                        return None
                segments.append(text + "]")
            else:
                return None
            segments.reverse()
            stack += segments
    except (KeyError, RuntimeError, ValueError):
        # Changed meanwhile, or an int without decimal text: the canonical walk decides.
        return None
    if len(seen) != count:
        return None
    if work > limit:
        return "work_cap"
    pieces.append(f"W{work};")
    digest.update("".join(pieces).encode("utf-8", "surrogatepass"))
    return digest.hexdigest(), work, nodes


__all__ = [
    "ParsedTree",
    "exact_tree_digest",
    "parsed_tree",
    "remember_parsed_tree",
    "tree_structural_digest",
]
