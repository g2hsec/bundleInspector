"""Which calls of a program depend on state that changes, and which functions other code can call.

One walk of a program visits a function with the values its variables hold at that moment. A
function that also runs later (an event handler, an export, a method of a published object) finds
the values other functions left, and arguments nobody in the file passes. This module names, from
the syntax alone, the calls such a later run can reach although the walk skipped them.

The relations over-approximate: a name depends on everything its value was computed from, and an
object on everything stored in it. They decide only which skipped calls stay undecided, never that
a call happens.
"""

from __future__ import annotations

from collections.abc import Callable, Collection, Iterable, Iterator
from dataclasses import dataclass, field
from typing import Any, Literal, NamedTuple

Node = dict[str, Any]
# A name is a pair: the identity of the node that declares it (the function's, or the program's for
# a top-level or global name) and its text. A function's own name has an empty text, the value it
# returns ends with "()", and the arguments it is called with end with "(...)".
Name = tuple[int, str]
Position = tuple[int, int]
# What the walk did with a call: bound its arguments to the called function, skipped it, or could
# not tell what it calls or whether it runs.
CallState = Literal["followed", "skipped", "unresolved"]

FUNCTION_TYPES = frozenset({"FunctionDeclaration", "FunctionExpression", "ArrowFunctionExpression"})
CLASS_TYPES = frozenset({"ClassDeclaration", "ClassExpression"})
LOOP_TYPES = frozenset({
    "ForStatement", "ForInStatement", "ForOfStatement", "WhileStatement", "DoWhileStatement",
})
# Methods of an Array, Map or Set that change what it contains.
_CONTENT_CHANGING_METHODS = frozenset({
    "add", "clear", "copyWithin", "delete", "fill", "pop", "push", "reverse", "set", "shift", "sort",
    "splice", "unshift",
})
# Natives that change their first argument.
_ARGUMENT_CHANGING_METHODS = frozenset({"assign", "defineProperty", "defineProperties"})
_SKIPPED_KEYS = frozenset({"loc", "range", "tokens", "comments"})
_RESULT = "()"
_ARGUMENTS = "(...)"
_NO_NAMES: frozenset[Name] = frozenset()
_END: Position = (1 << 62, 0)
_ALWAYS = 0  # In place of the function whose code relates two names: the relation needs no run.
_CALL_TYPES = frozenset({"CallExpression", "NewExpression"})
_SITE_TYPES = _CALL_TYPES | {"Literal", "TemplateLiteral"}
_WRITING_TYPES = frozenset({
    "AssignmentExpression", "CallExpression", "ForInStatement", "ForOfStatement", "UnaryExpression", "UpdateExpression",
})


def child_nodes(node: Node) -> Iterator[Node]:
    """The nodes directly inside ``node``."""
    for key, value in node.items():
        if key in _SKIPPED_KEYS:
            continue
        if isinstance(value, dict):
            yield value
        elif isinstance(value, list):
            yield from (item for item in value if isinstance(item, dict))


def pattern_names(pattern: Any) -> Iterator[str]:
    """The variables a binding or assignment pattern names."""
    pending = [pattern]
    while pending:
        node = pending.pop()
        if not isinstance(node, dict):
            continue
        kind = node.get("type")
        if kind == "Identifier":
            name = node.get("name")
            if isinstance(name, str) and name:
                yield name
        elif kind == "AssignmentPattern":
            pending.append(node.get("left"))
        elif kind == "RestElement":
            pending.append(node.get("argument"))
        elif kind == "ArrayPattern":
            pending.extend(node.get("elements") or ())
        elif kind == "ObjectPattern":
            pending.extend(node.get("properties") or ())
        elif kind == "Property":
            pending.append(node.get("value"))


def static_member_name(member: Node) -> str:
    """The text of a member's name, "" when it is computed."""
    key = member.get("property")
    if not isinstance(key, dict):
        return ""
    if member.get("computed"):
        value = key.get("value") if key.get("type") == "Literal" else None
        return str(value) if isinstance(value, (str, int)) and not isinstance(value, bool) else ""
    name = str(key.get("name") or "")
    return f"#{name}" if name and key.get("type") == "PrivateIdentifier" else name


def member_root(node: Any) -> Any:
    """`app` for `app.store.load`; the node itself when it reads no member."""
    while isinstance(node, dict) and node.get("type") in {"MemberExpression", "ChainExpression"}:
        node = node.get("object") if node.get("type") == "MemberExpression" else node.get("expression")
    return node


def written_targets(node: Node) -> Iterator[tuple[Any, bool]]:
    """References a node writes, each with whether the reference itself is, or what it holds."""
    kind = node.get("type")
    target: Any = None
    if kind in {"AssignmentExpression", "ForInStatement", "ForOfStatement"}:
        target = node.get("left")
    elif kind == "UpdateExpression" or kind == "UnaryExpression" and node.get("operator") == "delete":
        target = node.get("argument")
    elif kind == "CallExpression":
        callee = node.get("callee")
        arguments = node.get("arguments") or []
        if isinstance(callee, dict) and callee.get("type") == "MemberExpression":
            method = static_member_name(callee)
            if method in _CONTENT_CHANGING_METHODS:
                yield callee.get("object"), False
            elif method in _ARGUMENT_CHANGING_METHODS and arguments:
                yield arguments[0], False
    if isinstance(target, dict):
        if target.get("type") == "MemberExpression":
            yield target, True
        else:
            for name in pattern_names(target):
                yield {"type": "Identifier", "name": name}, True


def declared_names(function: Node) -> frozenset[str]:
    """Names that a function (or a program) declares for the code inside it.

    A declaration's own name belongs to the code around it, that of a function expression does not.
    """
    names = set(pattern_names(function.get("id"))) if function.get("type") == "FunctionExpression" else set()
    for param in function.get("params") or ():
        names.update(pattern_names(param))
    body = function.get("body")
    pending: list[Any] = list(body) if isinstance(body, list) else [body]
    while pending:
        node = pending.pop()
        if not isinstance(node, dict):
            continue
        kind = node.get("type")
        if kind in {"VariableDeclarator", "FunctionDeclaration", "ClassDeclaration"}:
            names.update(pattern_names(node.get("id")))
        elif kind == "CatchClause":
            names.update(pattern_names(node.get("param")))
        elif kind in {"ImportSpecifier", "ImportDefaultSpecifier", "ImportNamespaceSpecifier"}:
            names.update(pattern_names(node.get("local")))
        if kind not in FUNCTION_TYPES:
            pending.extend(child_nodes(node))
    return frozenset(names)


def static_methods(node: Node) -> Iterator[tuple[int, str]]:
    """The static methods of a named class: their `this` is the class."""
    name = (node.get("id") or {}).get("name")
    for element in (node.get("body") or {}).get("body") or () if name else ():
        value = element.get("value") if isinstance(element, dict) and element.get("static") else None
        if isinstance(value, dict) and value.get("type") == "FunctionExpression":
            yield id(value), str(name)


def top_level_writes(program: Node) -> dict[str, set[str]]:
    """Top-level names that code inside a function changes.

    Maps each to the members it changes: "" for the name itself, "*" when the member is not
    known (`cache[key] = value`, `queue.push(item)`).
    """
    writes: dict[str, set[str]] = {}
    owners: dict[int, str] = {}
    # Each node with the names its functions declare and the class its `this` stands for.
    pending: list[tuple[Node, frozenset[str] | None, str]] = [(program, None, "")]
    while pending:
        node, local, receiver = pending.pop()
        kind = node.get("type")
        if kind in CLASS_TYPES:
            owners.update(static_methods(node))
        if kind in FUNCTION_TYPES:
            local = (local or frozenset()) | declared_names(node)
            if kind != "ArrowFunctionExpression":
                receiver = owners.get(id(node), "")
        elif local is not None:
            for target, whole in written_targets(node):
                member = "" if whole else "*"
                while isinstance(target, dict) and target.get("type") == "MemberExpression":
                    member = static_member_name(target) or "*"
                    target = target.get("object")
                name = ""
                if isinstance(target, dict) and target.get("type") == "Identifier":
                    name = str(target.get("name"))
                    name = "" if name in local else name
                elif isinstance(target, dict) and target.get("type") == "ThisExpression" and member:
                    name = receiver
                if name:
                    writes.setdefault(name, set()).add(member)
        pending.extend((child, local, receiver) for child in child_nodes(node))
    return writes


def exported_names(program: Node) -> set[str]:
    """The local names a module exports."""
    names: set[str] = set()
    for statement in program.get("body") or ():
        if not isinstance(statement, dict):
            continue
        kind = statement.get("type")
        exported: list[Any] = []
        if kind == "ExportNamedDeclaration" and not statement.get("source"):
            declaration = statement.get("declaration") or {}
            exported = [declaration.get("id")]
            exported += [item.get("id") for item in declaration.get("declarations") or ()]
            exported += [item.get("local") for item in statement.get("specifiers") or ()]
        elif kind == "ExportDefaultDeclaration":
            declaration = statement.get("declaration") or {}
            exported = [declaration if declaration.get("type") == "Identifier" else declaration.get("id")]
        for target in exported:
            names.update(pattern_names(target))
    return names


def _result(name: Name) -> Name:
    """What a call of the value returns; a call of that again counts as the same result."""
    return name if name[1].endswith(_RESULT) else (name[0], name[1] + _RESULT)


def _arguments(name: Name) -> Name:
    return name[0], name[1] + _ARGUMENTS


class Site(NamedTuple):
    """A call, a construction or a literal in a function's own code."""

    node: Node
    position: Position
    in_loop: bool


@dataclass
class FunctionSyntax:
    """What one function's own code holds. The program counts as a function."""

    node: Node
    holder: FunctionSyntax | None
    position: Position = (0, 0)
    nested: list[FunctionSyntax] = field(default_factory=list)
    sites: list[Site] = field(default_factory=list)
    # The calls by name, each with the called name.
    calls: list[tuple[Site, Name]] = field(default_factory=list)
    # What a caller decides: the parameters and, in a function that is no method, `this`.
    params: tuple[Name, ...] = ()

    @property
    def identity(self) -> int:
        return id(self.node)


class _Context(NamedTuple):
    """How the code around an expression uses its value."""

    scopes: tuple[tuple[int, frozenset[str]], ...] = ()
    receiver: frozenset[Name] = _NO_NAMES
    # Whether code outside the program gets the value, what it is stored in, the variables that hold
    # exactly this value, and every name computed from it.
    out: bool = False
    holders: frozenset[Name] = _NO_NAMES
    same: frozenset[Name] = _NO_NAMES
    derived: frozenset[Name] = _NO_NAMES
    # Where the effect of the enclosing condition starts, and the outermost loop of the function.
    guard: Position | None = None
    loop: Position | None = None

    def read(self) -> _Context:
        return self._replace(out=False, holders=_NO_NAMES, same=_NO_NAMES) if self.out or self.holders else self

    def tested(self, position: Position) -> _Context:
        return self._replace(out=False, holders=_NO_NAMES, same=_NO_NAMES, guard=self.loop or position)

    def part(self) -> _Context:
        """For a part of the value: what holds the value holds it, but no variable is equal to it."""
        return self._replace(same=_NO_NAMES) if self.same else self


def _position(node: Node) -> Position:
    start = (node.get("loc") or {}).get("start") or {}
    return int(start.get("line") or 0), int(start.get("column") or 0)


_LEAVES = frozenset({
    "BreakStatement", "ContinueStatement", "DebuggerStatement", "EmptyStatement", "Literal", "PrivateIdentifier",
    "Super", "TemplateElement",
})
# Expressions whose value is, or holds, the value of their parts.
_CARRIERS = frozenset({
    "ArrayExpression", "ChainExpression", "ClassBody", "MethodDefinition", "ParenthesizedExpression", "Property",
    "PropertyDefinition", "SpreadElement", "TSAsExpression", "TSNonNullExpression", "TSSatisfiesExpression",
})
_CONTAINERS = frozenset({"ObjectExpression", *CLASS_TYPES})
_GIVEN_AWAY = frozenset({
    "ExportDefaultDeclaration", "TaggedTemplateExpression", "ThrowStatement", "YieldExpression",
})
_STORES = {
    "AssignmentExpression": ("left", "right"), "AssignmentPattern": ("left", "right"),
    "VariableDeclarator": ("id", "init"),
}


class StateDependence:
    """The functions of one program, how their results depend on names, and who can call them."""

    def __init__(self, program: Node) -> None:
        self.program = program
        self.functions: dict[int, FunctionSyntax] = {}
        self._declared = declared_names(program)
        # name -> (function whose code relates them or _ALWAYS, name that depends on it)
        self._dependents: dict[Name, set[tuple[int, Name]]] = {}
        # name -> functions whose later code runs only if a value read from the name allows it
        self._guards: dict[Name, list[tuple[FunctionSyntax, Position]]] = {}
        # name -> what other code reaches once it can reach the name
        self._reaches: dict[Name, set[Name]] = {}
        self._published: set[Name] = set()
        self._written: set[Name] = set()
        # The written names of which code changes a member, and those of which code uses the content:
        # it reads a member, calls the value or passes it on.
        self._stored: set[Name] = set()
        self._opened: set[Name] = set()
        # Getters and setters: reading or writing a member runs them.
        self._accessors: set[int] = set()
        # The names of what each call of a chain returns.
        self._results: dict[int, frozenset[Name]] = {}
        self._index()

    # ------------------------------------------------------------------ questions

    def top_level(self, names: Collection[str]) -> set[Name]:
        return {(id(self.program), name) for name in names}

    def functions_using(self, names: Collection[Name]) -> set[int]:
        """Functions whose result can depend on ``names``, and the functions that hold those."""
        reached = self._spread(names, (), self.functions, lambda call: "followed")[0]
        using: set[int] = set()
        for identity, function in self.functions.items():
            if (identity, "") not in reached:
                continue
            current: FunctionSyntax | None = function
            while current is not None and current.identity not in using:
                using.add(current.identity)
                current = current.holder
        using.discard(id(self.program))
        return using

    def calls_within(self, function: int) -> Iterator[Node]:
        """The calls of a function, those of the functions it holds included."""
        pending = [self.functions[function]]
        while pending:
            current = pending.pop()
            yield from (site.node for site in current.sites if site.node.get("type") in _CALL_TYPES)
            pending.extend(current.nested)

    def later_sites(self, call_state: Callable[[Node], CallState], shared: Collection[str] = ()) -> Iterator[Node]:
        """Calls and literals that a run the walk did not see can reach.

        Code outside the program calls published functions (exports, handlers, members of published
        objects) at any time, with arguments of its own, and those call others. They find the values
        that the code around them and other functions left in its variables. ``shared``: top-level
        names that other scripts of the page can read.
        """
        published, unseen = self._published | self.top_level(shared), self._unresolved_calls(call_state)
        running = self._reachable(published | unseen, calls=True) | self._accessors
        return self._sites_that_depend(self._written, self._unseen_arguments(published, unseen), running, call_state)

    def undecided_sites(self, call_state: Callable[[Node], CallState], shared: Collection[str] = ()) -> Iterator[Node]:
        """The same for a walk that stopped early: any function may still run, in any state.

        The program itself runs only once, and the walk leaves no record of code it did not come to.
        """
        published, unseen = self._published | self.top_level(shared), self._unresolved_calls(call_state)
        # Outside code may have changed what the program declares; the walk already knows nothing of the rest.
        changed = {name for name in published if name[0] != id(self.program) or name[1] in self._declared}
        yield from self._sites_that_depend(
            self._written | changed, self._unseen_arguments(published, unseen),
            self.functions.keys() - {id(self.program)}, call_state,
        )
        # A later pass of a loop evaluates its body again.
        for function in self.functions.values():
            yield from (site.node for site in function.sites if site.in_loop)

    def _unresolved_calls(self, call_state: Callable[[Node], CallState]) -> set[Name]:
        return {
            called for function in self.functions.values() for site, called in function.calls
            if call_state(site.node) == "unresolved"
        }

    def _unseen_arguments(self, published: set[Name], calls: set[Name]) -> list[Name]:
        """What decides the arguments of a published function's callers and those of unresolved calls."""
        callable_functions = self._reachable(published, calls=False)
        params = [name for identity in callable_functions for name in self.functions[identity].params]
        return [*params, *map(_arguments, calls)]

    def _reachable(self, names: Collection[Name], *, calls: bool) -> set[int]:
        """The functions that ``names`` lead to, with ``calls`` also those that such a function calls."""
        reached = set(names)
        pending = list(reached)
        while pending:
            name = pending.pop()
            following = list(self._reaches.get(name, ()))
            if calls and name[1] == "" and name[0] in self.functions:
                following += [called for _site, called in self.functions[name[0]].calls]
            for other in following:
                if other not in reached:
                    reached.add(other)
                    pending.append(other)
        return {identity for identity in self.functions if (identity, "") in reached}

    def _sites_that_depend(
        self, written: Collection[Name], known: Collection[Name], running: Collection[int],
        call_state: Callable[[Node], CallState],
    ) -> Iterator[Node]:
        for identity, start in self._spread(written, known, running, call_state)[1].items():
            yield from (site.node for site in self.functions[identity].sites if site.position >= start)

    def _spread(
        self, written: Collection[Name], known: Collection[Name], running: Collection[int],
        call_state: Callable[[Node], CallState],
    ) -> tuple[set[Name], dict[int, Position]]:
        """The names that depend on the given ones, and where the code of each function starts to.

        Only code of the ``running`` functions finds another value in a variable. The function that
        declares a ``written`` one creates it anew in each run, so its own code finds none there. An
        object or a function whose content changes is the same one everywhere: also a variable that
        code of an earlier run took it from another holds the changed one.
        """
        reached = dict.fromkeys(known, False)  # name -> whether the content of its value changes
        pending = [(name, name[0], name in self._stored) for name in written]
        pending += [(name, _ALWAYS, False) for name in known]
        starts: dict[int, Position] = {}

        def reach(name: Name, content: bool = False) -> None:
            if name not in reached or content and not reached[name]:
                reached[name] = content
                pending.append((name, _ALWAYS, content))

        while pending:
            name, declaring, content = pending.pop()
            # What a function returns, and what an object holds, is content.
            content = content or name[1] == ""
            for identity, dependent in self._dependents.get(name, ()):
                if (
                    identity == _ALWAYS or identity != declaring and identity in running
                    or content and (dependent in self._opened or dependent[1] == "")
                ):
                    reach(dependent, content)
            guarded = [
                (function, start) for function, start in self._guards.get(name, ())
                if function.identity != declaring and function.identity in running
            ]
            while guarded:
                function, start = guarded.pop()
                if starts.get(function.identity, _END) <= start:
                    continue
                starts[function.identity] = start
                for site, called in function.calls:
                    if site.position >= start and call_state(site.node) == "skipped":
                        # It passes arguments of its own.
                        reach(_arguments(called))
                guarded.extend(
                    (inner, (0, 0)) for inner in function.nested
                    if inner.position > start and inner.node.get("type") != "FunctionDeclaration"
                )
        return set(reached), starts

    # ------------------------------------------------------------------ construction

    def _named(self, name: Any, context: _Context) -> Name:
        text = str(name)
        for scope, declared in context.scopes:
            if text in declared:
                return scope, text
        return id(self.program), text

    def _names_of(self, target: Any, context: _Context) -> frozenset[Name]:
        """The names of what ``target`` belongs to.

        `Api` for `Api.prototype.load` and `new Api().load`, the result of `make` for `make().load`.
        A call on a result returns the same object again, as fluent interfaces do.
        """
        root = member_root(target)
        calls: list[int] = []
        while isinstance(root, dict) and root.get("type") in _CALL_TYPES:
            if id(root) in self._results:
                return self._results[id(root)]
            # `send.bind(client)` is `send`, any other call gives what the function returns.
            if root.get("type") == "CallExpression" and static_member_name(root.get("callee") or {}) != "bind":
                calls.append(id(root))
            root = member_root(root.get("callee"))
        kind = root.get("type") if isinstance(root, dict) else None
        if kind == "ThisExpression":
            names = context.receiver
        elif kind in FUNCTION_TYPES or kind in _CONTAINERS:
            names = frozenset({(id(root), "")})
        else:
            names = frozenset(self._named(name, context) for name in pattern_names(root))
        if calls:
            names = frozenset(map(_result, names))
            self._results.update(dict.fromkeys(calls, names))
        return names

    def _depend(self, source: Name, target: Name, function: FunctionSyntax | None = None) -> None:
        """``target`` depends on ``source``: by what ``function`` computes, or whatever runs."""
        self._dependents.setdefault(source, set()).add((function.identity if function else _ALWAYS, target))

    def _reach(self, source: Name, target: Name) -> None:
        self._reaches.setdefault(source, set()).add(target)

    def _hand_over(self, value: Name, context: _Context) -> None:
        """Record where a value goes: what reaches the place it is stored in, reaches the value."""
        if context.out:
            self._published.add(value)
        self._name(value, context.holders)

    def _name(self, value: Name, names: Iterable[Name]) -> None:
        """Let code reach ``value`` and the result of its call through ``names``, and pass it arguments."""
        for name in names:
            self._reach(name, value)
            self._reach(_result(name), _result(value))
            self._depend(_arguments(name), _arguments(value))
            self._depend(_arguments(_result(name)), _arguments(_result(value)))

    def _use(self, value: Name, owner: FunctionSyntax, context: _Context) -> None:
        """Record what the code around it does with a value that has a name."""
        self._depend(value, (owner.identity, ""), owner)
        for name in context.derived:
            self._depend(value, name, owner)
        if context.guard is not None:
            self._guards.setdefault(value, []).append((owner, context.guard))
        self._hand_over(value, context)
        for name in context.same:
            # Both names hold one object: what is stored through one, the other has too.
            self._reach(value, name)
            self._depend(name, value)

    def _index(self) -> None:
        program = FunctionSyntax(self.program, None)
        self.functions[program.identity] = program
        self._published.update(self.top_level(exported_names(self.program)))
        pending: list[tuple[Node, FunctionSyntax, _Context]] = [(self.program, program, _Context())]
        while pending:
            node, owner, context = pending.pop()
            kind = node.get("type")
            if kind in _SITE_TYPES:
                owner.sites.append(Site(node, _position(node), context.loop is not None))
            if kind in _WRITING_TYPES:
                for target, whole in written_targets(node):
                    names = self._names_of(target, context)
                    self._written |= names
                    if not whole or isinstance(target, dict) and target.get("type") == "MemberExpression":
                        self._stored |= names
            if kind in _LEAVES:
                continue
            if kind in FUNCTION_TYPES:
                owner, context = self._enter_function(node, owner, context)
            pending.extend((child, owner, inner) for child, inner in self._parts(node, owner, context))

    def _enter_function(
        self, node: Node, owner: FunctionSyntax, context: _Context,
    ) -> tuple[FunctionSyntax, _Context]:
        kind = node.get("type")
        function = FunctionSyntax(node, owner, _position(node))
        self.functions[function.identity] = function
        owner.nested.append(function)
        own = (function.identity, "")
        names = set(context.holders)
        text = (node.get("id") or {}).get("name")
        if text:
            names.add(self._named(text, context) if kind == "FunctionDeclaration" else (function.identity, str(text)))
        if kind != "FunctionDeclaration":
            self._use(own, owner, context)
        self._reach(own, _result(own))
        self._name(own, names)
        for name in names:
            self._depend(own, name)
        function.params = tuple(
            (function.identity, param) for pattern in node.get("params") or () for param in pattern_names(pattern)
        )
        for param in function.params:
            self._depend(_arguments(own), param)
        # What code stores in a parameter, its caller can reach.
        self._published.update(function.params)
        receiver = context.receiver
        if kind != "ArrowFunctionExpression":
            receiver = frozenset(names or {own})
            if kind == "FunctionDeclaration" or context.out or context.same or not context.holders:
                this = (function.identity, "this")
                receiver |= {this}
                function.params += (this,)
        inner = _Context(scopes=((function.identity, declared_names(node)), *context.scopes), receiver=receiver)
        if kind == "ArrowFunctionExpression" and (node.get("body") or {}).get("type") != "BlockStatement":
            inner = inner._replace(holders=frozenset({_result(own)}))
        return function, inner

    def _parts(self, node: Node, owner: FunctionSyntax, context: _Context) -> Iterator[tuple[Node, _Context]]:
        """The nodes inside ``node``, each with how the program uses its value."""
        kind = str(node.get("type"))
        default = context.read()
        placed: list[tuple[Any, _Context]] = []
        skipped: Any = None
        if kind in {"Identifier", "ThisExpression"}:
            for name in self._names_of(node, context):
                self._use(name, owner, context)
                if name[0] == id(self.program) and name[1] not in self._declared:
                    # A name of the page or of another file: what is stored in it is public.
                    self._published.add(name)
            return
        if kind in FUNCTION_TYPES:
            placed = [(node.get("body"), context)]
        elif kind in _CALL_TYPES:
            placed = self._call_parts(node, owner, context)
        elif kind == "MemberExpression":
            # A read member needs its object: `client.send` throws while there is no client.
            whole, holder = context.part(), node.get("object")
            if whole.guard is None and not (isinstance(holder, dict) and holder.get("type") == "ThisExpression"):
                whole = whole._replace(guard=context.loop or _position(node))
            self._opened |= self._names_of(holder, context)
            placed = [(holder, whole)]
            skipped = None if node.get("computed") else node.get("property")
        elif kind in _STORES:
            target, value = (node.get(key) for key in _STORES[kind])
            names = self._names_of(target, context)
            exact = isinstance(target, dict) and target.get("type") == "Identifier"
            if exact and node.get("operator", "=") == "=":
                skipped = target
            if context.out:
                self._published.update(names)
            placed = [(value, context._replace(
                holders=context.holders | names, same=context.same | names if exact else context.same,
                derived=context.derived | names,
            ))]
            if node.get("operator") in {"||=", "&&=", "??="}:
                placed.append((target, context.tested(_position(node))))
        elif kind in _CONTAINERS:
            default = self._container(node, owner, context)
        elif kind in _CARRIERS:
            default = context.part()
            if kind == "SpreadElement":
                self._opened |= self._names_of(node.get("argument"), context)
            elif node.get("kind") in {"get", "set"}:
                self._accessors.add(id(node.get("value")))
            skipped = None if node.get("computed") or node.get("shorthand") else node.get("key")
        elif kind in {"IfStatement", "SwitchCase"}:
            placed = [(node.get("test"), context.tested(_position(node)))]
        elif kind == "SwitchStatement":
            placed = [(node.get("discriminant"), context.tested(_position(node)))]
        elif kind == "ConditionalExpression":
            placed = [
                (node.get("test"), context.tested(_position(node))),
                (node.get("consequent"), context), (node.get("alternate"), context),
            ]
        elif kind == "LogicalExpression":
            placed = [
                (node.get("left"), context._replace(guard=context.loop or _position(node))), (node.get("right"), context),
            ]
        elif kind in LOOP_TYPES:
            position = context.loop or _position(node)
            default = default._replace(loop=position, guard=None)
            tested = default.tested(position)
            left = node.get("left")
            if isinstance(left, dict) and left.get("type") == "VariableDeclaration":
                left = ((left.get("declarations") or [{}])[0] or {}).get("id")
            self._opened |= self._names_of(node.get("right"), context)
            placed = [
                (node.get("test"), tested), (node.get("right"), tested._replace(derived=self._names_of(left, context))),
            ]
        elif kind == "SequenceExpression":
            placed = [((node.get("expressions") or [None])[-1], context)]
        elif kind == "AwaitExpression":
            placed = [(node.get("argument"), context._replace(guard=context.loop or _position(node)))]
        elif kind == "ReturnStatement":
            placed = [(node.get("argument"), default._replace(holders=frozenset({(owner.identity, _RESULT)})))]
        elif kind in _GIVEN_AWAY:
            default = default._replace(out=True)
        elif kind.startswith("JSX"):
            default = context._replace(out=True, same=_NO_NAMES)
        for child in child_nodes(node):
            if child is not skipped:
                yield child, next((inner for value, inner in placed if value is child), default)

    def _call_parts(self, node: Node, owner: FunctionSyntax, context: _Context) -> list[tuple[Any, _Context]]:
        callee, site = node.get("callee"), Site(node, _position(node), context.loop is not None)
        called = self._names_of(callee, context)
        owner.calls.extend((site, name) for name in called)
        for used in (callee, *(node.get("arguments") or ())):
            self._opened |= self._names_of(used, context)
        for value in self._names_of(node, context):
            self._hand_over(value, context)
        passed = {_arguments(name) for name in called}
        given = context.read()._replace(out=True, derived=context.derived | passed)
        first, *others = node.get("arguments") or [None]
        # `Object.assign(Api.prototype, methods)`, `extend(app, plugin)`: the first gets the others.
        added = given._replace(holders=self._names_of(first, context))
        return [(callee, context.tested(site.position)), (first, given), *((item, added) for item in others)]

    def _container(self, node: Node, owner: FunctionSyntax, context: _Context) -> _Context:
        """The context of the members of an object literal or a class: the container holds them."""
        own = (id(node), "")
        self._use(own, owner, context)
        names = {own, *context.holders}
        text = (node.get("id") or {}).get("name")
        if text:
            name = self._named(text, context)
            names.add(name)
            self._reach(own, name)
            self._reach(name, own)
        return _Context(
            scopes=context.scopes, holders=frozenset(names), receiver=frozenset(names),
            derived=context.derived, loop=context.loop,
        )
