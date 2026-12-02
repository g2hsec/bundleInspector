"""
Webpack/Vite chunk analyzer.

Analyzes JavaScript bundles to extract chunk manifests,
lazy-loaded routes, and code-split boundaries.
"""

from __future__ import annotations

import hashlib
import re
from bisect import bisect_left
from collections.abc import Iterator
from dataclasses import dataclass, field
from typing import Any

from bundleInspector.parser.bundle_runtime import (
    KIND_WEBPACK_CHUNK,
    MAX_CHUNK_IDS,
    ChunkUrlRule,
    PublicPath,
    analyze_bundle_runtime,
    analyze_source_text,
)
from bundleInspector.parser.js_string_codec import (
    AST_SOURCE_SHA256_METADATA_KEY,
    authoritative_ast_source_coordinate_space,
)
from bundleInspector.parser.lexical_context import LexicalGoal, is_line_terminator
from bundleInspector.rules.base import AnalysisContext, BaseRule, RuleResult
from bundleInspector.rules.detectors.routes import (
    RouteAstLink,
    RouteDetector,
    route_record_occurrence,
)
from bundleInspector.storage.models import (
    Category,
    Confidence,
    IntermediateRepresentation,
    Severity,
)

# DQ-D08: a bare `path: "..."` match yields many values that are NOT app routes -- asset/code
# file paths, URLs (the endpoint detector's territory), and SVG path data / free text. Gating
# these removes the dominant route_path false positives without dropping real routes (which are
# extensionless tokens like "/admin" or nested "users/edit").
_NON_ROUTE_EXT_RE = re.compile(
    r"\.(?:js|mjs|cjs|jsx|ts|tsx|vue|svelte|css|scss|sass|less|json|map|png|jpe?g|gif|svg|"
    r"webp|avif|woff2?|ttf|otf|eot|ico|wasm|txt|md|html?|xml|csv|pdf)$",
    re.IGNORECASE,
)
# Compact SVG path data (`M12,2C6.48,2,2,6.48,2,12z`): a moveto, a number, then at least one more
# drawing command. Each repetition class excludes the command letter that ends it, so a match is
# linear.
_SVG_PATH_DATA_RE = re.compile(
    r"[Mm][\s,]*[-+]?\.?\d[\d\s.,eE+\-]*[LlHhVvCcSsQqTtAaZz][\dLlHhVvCcSsQqTtAaZzMm\s.,eE+\-]*"
)
# `node:path`, `mailto:x`, `javascript:void(0)`: a URI scheme prefix, never a client route
# (route parameters are `:id` segments, which never follow a bare leading word).
_URI_SCHEME_PREFIX_RE = re.compile(r"[A-Za-z][A-Za-z0-9+.\-]{0,31}:")
# Astral code points occupy two UTF-16 code units in utf16-coordinate ASTs.
_ASTRAL_CHAR_RE = re.compile(r"[\U00010000-\U0010FFFF]")
_AST_SKIPPED_FIELDS = frozenset({"loc", "range", "raw", "errors", "comments", "tokens"})
# Route-record keys (case-insensitive superset of RouteDetector.STRONG_KEYS). An object carrying
# one is route configuration and is never classified as a non-route option bag.
_ROUTE_RECORD_KEYS = frozenset(RouteDetector.STRONG_KEYS) | {
    "redirect", "meta", "props", "beforeenter", "alias",
}
# socket.io / engine.io client and server options; their `path` is the transport handshake path.
_SOCKET_IO_OPTION_KEYS = frozenset({
    "transports", "upgrade", "rememberUpgrade", "forceNew", "multiplex", "reconnection",
    "reconnectionAttempts", "reconnectionDelay", "reconnectionDelayMax", "randomizationFactor",
    "autoConnect", "timestampRequests", "timestampParam", "forceBase64", "perMessageDeflate",
    "transportOptions", "closeOnBeforeunload", "ackTimeout", "extraHeaders", "pingInterval",
    "pingTimeout", "upgradeTimeout", "maxHttpBufferSize", "allowUpgrades", "serveClient",
    "connectTimeout", "allowEIO3", "httpCompression", "wsEngine", "allowRequest",
    "connectionStateRecovery",
})
# Options that other libraries also use (a generic bag with one of them is not socket.io
# configuration); every other socket.io option key above is specific to socket.io/engine.io.
_GENERIC_SOCKET_IO_OPTION_KEYS = frozenset({
    "upgrade", "pingInterval", "pingTimeout", "connectTimeout", "extraHeaders", "httpCompression",
    "perMessageDeflate",
})
SPECIFIC_SOCKET_IO_OPTION_KEYS = _SOCKET_IO_OPTION_KEYS - _GENERIC_SOCKET_IO_OPTION_KEYS
_SOCKET_IO_FACTORIES = frozenset({"io", "lookup", "Manager"})
# Cookie attributes; their `path` is a cookie scope, not a route or a request target.
_COOKIE_ATTRIBUTE_KEYS = frozenset({
    "expires", "maxAge", "max-age", "sameSite", "samesite", "httpOnly", "httponly", "partitioned",
})
# Node core module names: an object mapping two or more of them is a polyfill/alias table.
_NODE_CORE_MODULES = frozenset({
    "assert", "buffer", "child_process", "cluster", "console", "constants", "crypto", "dgram",
    "dns", "events", "fs", "http", "http2", "https", "module", "net", "os", "perf_hooks",
    "process", "punycode", "querystring", "readline", "stream", "string_decoder", "sys",
    "timers", "tls", "tty", "url", "util", "vm", "worker_threads", "zlib",
})
_GLOBAL_OWNERS = frozenset({"window", "self", "globalThis"})


def _object_keys(obj: dict[str, Any]) -> set[str]:
    keys: set[str] = set()
    for prop in obj.get("properties") or []:
        if isinstance(prop, dict) and prop.get("type") == "Property":
            name = RouteDetector._extract_property_name(prop.get("key"))
            if name:
                keys.add(name)
    return keys


def is_socket_io_option_bag(obj: dict[str, Any], holder: dict[str, Any] | None) -> bool:
    """Whether an object literal is socket.io / engine.io configuration (its `path` is the
    transport handshake path, not a client route).

    Evidence: one option key only socket.io uses (`transports`, `reconnectionAttempts`,
    `serveClient`, ...), two of the options other libraries share (`upgrade`, `pingTimeout`),
    or an argument of a socket.io factory call (`io`, `lookup`, `Manager`, `io.connect`, through
    any receiver: `(0, r.io)(...)`, `r.Manager`). An object with route-record keys is never one.
    The endpoint detector reports the `path` literal of every such bag (see
    `EndpointDetector._request_context_literals`), so excluding it from route clues erases
    nothing.
    """
    if obj.get("type") != "ObjectExpression":
        return False
    keys = _object_keys(obj)
    if {key.lower() for key in keys} & _ROUTE_RECORD_KEYS:
        return False
    if keys & SPECIFIC_SOCKET_IO_OPTION_KEYS or len(keys & _GENERIC_SOCKET_IO_OPTION_KEYS) >= 2:
        return True
    if holder is None or holder.get("type") not in {"CallExpression", "NewExpression"}:
        return False
    if not any(argument is obj for argument in holder.get("arguments") or []):
        return False
    callee = holder.get("callee")
    if (
        isinstance(callee, dict) and callee.get("type") == "CallExpression"
        and len(callee.get("arguments") or []) == 1
        and RouteDetector._callee_last_name(callee.get("callee")) == "Object"
    ):
        # webpack 4 interop: `Object(r.io)(url, opts)` calls the imported binding itself.
        callee = (callee.get("arguments") or [None])[0]
    name = RouteDetector._callee_last_name(callee)
    if name in _SOCKET_IO_FACTORIES:
        return True
    return name == "connect" and RouteDetector._object_name(callee).lower() in {"io", "socketio"}

# RT-04: a reportable webpack chunk-filename function always carries one of two runtime markers.
# webpack 5 assigns it to `<runtime>.u` (`t.u = e => ...`); webpack <= 4 (`jsonpScriptSrc`, the
# inline `script.src = ...`) starts it with the public-path member (`<runtime>.p + ...`). The scan
# runs on comment-masked text, so it is a superset of every such rule site, and it gates the
# runtime walk: a bundle without a marker pays one linear regex pass. Each quantifier is a single
# character-class run between fixed tokens, so a scan is linear. Group 1 = `u`, group 2 = `p`.
_RUNTIME_MARKER_RE = re.compile(r"\.\s*(?:(u)\s*=(?![=>])|(p)[\s)]*\+(?!\+))")
# `BundleRuntimeFacts.truncated` entries that can drop a chunk filename. (Its `references` bound
# only concerns worker / importScripts / Vite / Next references, which this pass does not report.)
_CHUNK_MAP_BOUNDS = frozenset({"chunk_ids", "chunk_rules"})
# R2-01: a chunk map is one fact about one runtime. At most this many chunk scripts of one file
# are reported one finding each (named chunks first, then the ids the runtime's own table names,
# then ids taken from `X.e(<id>)` calls); every rule that names more is summarized by one
# `webpack_chunk_map` finding with its id count, a URL template and bounded samples. The scan's
# dependency frontier fetches from the runtime facts, never from these findings, so the summary
# loses no collection coverage (its completeness note carries `coverage_preserved`).
_MAX_WEBPACK_CHUNK_FINDINGS = 100
# Individual findings for ids that only `X.e(<id>)` calls supply (they multiply across rules).
_MAX_ENSURE_ID_CHUNK_FINDINGS = 32
# Sample sizes carried by one `webpack_chunk_map` summary.
_CHUNK_MAP_URL_SAMPLE = 12
_CHUNK_MAP_NAME_SAMPLE = 256
KIND_WEBPACK_CHUNK_MAP = "webpack_chunk_map"
# bundle_runtime resolves such a filename on its own, without the public path.
_ABSOLUTE_SCRIPT_URL_RE = re.compile(r"(?:https?:)?//", re.IGNORECASE)
_FUNCTION_NODE_TYPES = frozenset({
    "FunctionExpression", "ArrowFunctionExpression", "FunctionDeclaration",
})
# bundle_runtime reads no chunk-filename function with more statements than this (its case bound).
_MAX_CHUNK_FUNCTION_STATEMENTS = 4096

@dataclass
class ChunkInfo:
    """Information about a code-split chunk."""
    chunk_id: str
    chunk_name: str = ""
    route: str = ""
    source_file: str = ""
    dependencies: list[str] = field(default_factory=list)
    is_lazy: bool = False
    is_entry: bool = False


def _url_template(values: list[str]) -> str:
    """`prefix${...}suffix` shared by sample URLs (the one URL itself when there is one)."""
    if not values:
        return "${...}"
    if len(values) == 1:
        return values[0]
    prefix = values[0]
    suffix = values[0]
    for value in values[1:]:
        while not value.startswith(prefix):
            prefix = prefix[:-1]
        while not value.endswith(suffix):
            suffix = suffix[1:]
    shortest = min(len(value) for value in values)
    suffix = suffix[max(0, len(prefix) + len(suffix) - shortest):]
    return f"{prefix}${{...}}{suffix}"


class _ChunkMapPlan:
    """The chunk ids one reportable rule names, in report order, without evaluating them all.

    Ids come from the rule's own table (named ones first) and, for a rule that accepts ids it
    does not name, from `X.e(<id>)` calls, bounded like `ChunkUrlRule.filenames`. Only the ids
    that are reported or sampled are evaluated.
    """

    def __init__(
        self, line: int, node_type: str, rule: ChunkUrlRule, ensure_ids: tuple[str, ...],
    ) -> None:
        self.line = line
        self.node_type = node_type
        self.rule = rule
        self.names = ChunkAnalyzer._chunk_name_table(rule.expression)
        table = tuple(dict.fromkeys(rule.chunk_ids))
        self.table_ids = frozenset(table)
        named = [chunk_id for chunk_id in table if ChunkAnalyzer._chunk_display_name(self.names, chunk_id)]
        named_set = frozenset(named)
        self.tiers: dict[str, list[str]] = {
            "named": named,
            "table": [chunk_id for chunk_id in table if chunk_id not in named_set],
            "ensure": [],
        }
        self.constant: str | None = None
        if rule.accepts_unknown_ids:
            room = max(0, MAX_CHUNK_IDS - len(table))
            extra = [chunk_id for chunk_id in ensure_ids if chunk_id not in self.table_ids][:room]
            if extra or table:
                self.tiers["ensure"] = extra
            else:
                # A constant function names no id: its one filename is reported once, id-less
                # (`ChunkUrlRule.filenames` proves the function ignores the id).
                constant = rule.filenames(())
                if constant:
                    self.constant = constant[0][1]
                    self.tiers["ensure"] = [""]
        self.id_count = sum(len(ids) for ids in self.tiers.values())
        self.covered: set[str] = set()
        self.samples: list[str] = []

    def ids_of(self, tier: str) -> list[str]:
        return self.tiers[tier]

    def unreported_ids(self) -> list[str]:
        return [
            chunk_id for tier in ("named", "table", "ensure") for chunk_id in self.tiers[tier]
            if chunk_id not in self.covered
        ]

    def id_source(self, chunk_id: str) -> str:
        if chunk_id in self.table_ids:
            return "chunk_table"
        return "ensure_call" if chunk_id else "constant"

    def source_counts(self) -> dict[str, int]:
        ensure = [chunk_id for chunk_id in self.tiers["ensure"] if chunk_id]
        counts = {"chunk_table": len(self.table_ids), "ensure_call": len(ensure)}
        if self.tiers["ensure"] == [""]:
            counts["constant"] = 1
        return counts

    def row(
        self, chunk_id: str, public_paths: tuple[PublicPath, ...], request_path: Any,
    ) -> tuple[str, str, dict[str, Any]] | None:
        """(request path, filename, public-path metadata) of one id, or None without a script."""
        filename = self.constant if chunk_id == "" and self.constant is not None else self.rule.filename(chunk_id)
        if filename is None:
            return None
        owned = [path for path in public_paths if path.owner == self.rule.owner]
        value, metadata = request_path(filename, owned)
        return value, filename, metadata

    def first_filename(
        self, public_paths: tuple[PublicPath, ...], request_path: Any,
    ) -> tuple[str, str, dict[str, Any]] | None:
        for tier in ("named", "table", "ensure"):
            for chunk_id in self.tiers[tier][:_CHUNK_MAP_URL_SAMPLE]:
                row = self.row(chunk_id, public_paths, request_path)
                if row is not None:
                    return row
        return None


@dataclass
class ChunkManifest:
    """Parsed chunk manifest."""
    bundler: str = ""  # webpack, vite, rollup, parcel
    chunks: list[ChunkInfo] = field(default_factory=list)
    routes: dict[str, str] = field(default_factory=dict)  # route -> chunk
    entrypoints: list[str] = field(default_factory=list)


class ChunkAnalyzer(BaseRule):
    """
    Detect and analyze Webpack/Vite code-split chunks.

    Finds:
    - Chunk manifest data (webpackJsonp, __webpack_require__)
    - Dynamic imports with route mappings
    - Lazy-loaded component paths
    - Route-to-chunk mappings
    - Hidden routes not linked in navigation
    - Lazy chunk scripts named by a production webpack runtime chunk map (`webpack_chunk`)
    """

    id = "chunk-analyzer"
    name = "Chunk Analyzer"
    description = "Analyzes code-split chunks to discover hidden routes and lazy-loaded components"
    category = Category.ENDPOINT
    severity = Severity.INFO
    enabled = True

    # Webpack patterns
    WEBPACK_PATTERNS = [
        # webpackJsonp / webpackChunk push
        (r'(?:webpackJsonp|webpackChunk\w*)\s*(?:\.\s*push|=)', "webpack_chunk_push"),
        # __webpack_require__.e(chunkId) -> dynamic chunk loading
        (r'__webpack_require__\.e\s*\(\s*["\']?(\w+)["\']?\s*\)', "webpack_require_ensure"),
        # webpack chunk loading: __webpack_require__.f.j
        (r'__webpack_require__\.f\.j\s*=', "webpack_chunk_loader"),
        # Webpack public path
        (r'__webpack_require__\.p\s*=\s*["\']([^"\']+)["\']', "webpack_public_path"),
    ]

    # Vite patterns
    VITE_PATTERNS = [
        # Vite dynamic import
        (r'__vite__mapDeps\s*\(', "vite_map_deps"),
        # Vite preload
        (r'__vitePreload\s*\(', "vite_preload"),
    ]

    # Route configuration patterns
    ROUTE_PATTERNS = [
        # React Router style: { path: "/foo", component: lazy(() => import("./Foo")) }. The
        # look-behind keeps `subpath:` / `filepath:` / `$path:` keys from matching as `path:`.
        (r'(?<![\w$])path\s*:\s*["\']([^"\']+)["\']', "route_path"),
        # Vue Router style: { path: "/foo", component: () => import("./Foo.vue") }
        (r'component\s*:\s*\(\)\s*=>\s*import\s*\(\s*["\']([^"\']+)["\']', "lazy_component"),
        # Next.js page paths. Bounded ({1,200}): the lazy unbounded ([^"\']+?) before the required
        # extension suffix scanned to EOF from every `page/` start -> O(n^2) on a long `page/`-repeated
        # string literal (reached on the DEFAULT pipeline via ChunkAnalyzer.match). A real page path
        # is short, so the match set is unchanged.
        (r'pages?[/\\]([^"\']{1,200}?)(?:\.tsx?|\.jsx?|\.vue)', "nextjs_page"),
    ]

    # Dynamic import patterns
    IMPORT_PATTERNS = [
        # import(/* webpackChunkName: "foo" */ "./bar")
        (r'import\s*\(\s*/\*\s*webpackChunkName\s*:\s*["\']([^"\']+)["\']\s*\*/\s*["\']([^"\']+)["\']', "webpack_named_chunk"),
        # import("./path")
        (r'import\s*\(\s*["\']([^"\']+)["\']', "dynamic_import"),
        # React.lazy(() => import("./path"))
        (r'lazy\s*\(\s*\(\)\s*=>\s*import\s*\(\s*["\']([^"\']+)["\']', "react_lazy"),
        # loadable(() => import("./path"))
        (r'loadable\s*\(\s*\(\)\s*=>\s*import\s*\(\s*["\']([^"\']+)["\']', "loadable_import"),
    ]

    # Chunk-to-route mapping patterns (common in build outputs)
    CHUNK_ROUTE_PATTERNS = [
        # { "chunkId": "src_pages_Dashboard" } or similar manifest entries
        (r'["\']?(src[_/](?:pages|views|routes|screens)[_/][^"\'}\s,]+)["\']?', "chunk_page_path"),
    ]

    @staticmethod
    def _mask_comments(source: str, mask_block: bool = True) -> str:
        """Return `source` with comment bytes replaced by spaces, preserving length and newlines
        (so precomputed offset-to-line lookups stay correct) so commented-out config is not
        mis-reported as live routes. String, template, and regex literals are skipped -- a URL like
        "https://x" inside a string, or the escaped slashes in a regex like /\\/\\//g, are never
        treated as a `//` comment. Template interpolations `${ ... }` (including nested template
        literals) are tracked with a brace stack so their code is scanned normally and an inner
        template's backtick is never mistaken for the outer template's terminator.

        When `mask_block` is False, only a syntactically recognized webpack chunk-name comment is
        retained; every ordinary block comment remains inert. The dynamic-import scan needs that
        one metadata form (`/* webpackChunkName: "x" */`) but must never execute arbitrary comment
        text as a dependency."""
        out = list(source)
        i, n = 0, len(source)
        ctx = "code"          # "code" | "sq" (') | "dq" (") | "tpl" (` template string)
        interp = []           # brace-depth counter per active ${ ... } interpolation (a stack)
        lexical_goal = LexicalGoal()
        while i < n:
            ch = source[i]
            nxt = source[i + 1] if i + 1 < n else ""
            if ctx in ("sq", "dq"):
                if ch == "\\":
                    i += 2                       # skip escaped char inside the string
                    continue
                if ch == ("'" if ctx == "sq" else '"'):
                    ctx = "code"
                    lexical_goal.note_operand()
                i += 1
                continue
            if ctx == "tpl":
                if ch == "\\":
                    i += 2                       # skip escaped char inside the template
                    continue
                if ch == "`":
                    ctx = "code"
                    lexical_goal.note_operand()
                    i += 1
                    continue
                if ch == "$" and nxt == "{":
                    interp.append(0)             # enter interpolation code; } at depth 0 exits it
                    ctx = "code"
                    lexical_goal.enter_template_expression()
                    i += 2
                    continue
                i += 1                           # ordinary template character
                continue
            # ctx == "code"
            if ch == "'":
                ctx = "sq"
                i += 1
                continue
            if ch == '"':
                ctx = "dq"
                i += 1
                continue
            if ch == "`":
                ctx = "tpl"
                i += 1
                continue
            if ch == "/" and nxt == "/":
                # line comment: always a comment in any context; never carries magic info.
                out[i] = out[i + 1] = " "
                i += 2
                while i < n and not is_line_terminator(source[i]):
                    out[i] = " "
                    i += 1
                # A comment is whitespace-equivalent: keep the lexical goal so a following `/`
                # after an operand (a / b) remains division, not a regex start.
                continue
            if ch == "/" and nxt == "*":
                # Block comments are always inert. The dynamic-import view retains only the exact
                # webpack chunk-name metadata grammar consumed by IMPORT_PATTERNS.
                start = i
                i += 2
                while i < n and not (source[i] == "*" and (source[i + 1] if i + 1 < n else "") == "/"):
                    i += 1
                i = min(i + 2, n)                # consume the closing */ (or run to EOF)
                comment_text = source[start:i]
                keep_magic = not mask_block and re.fullmatch(
                    r"/\*\s*webpackChunkName\s*:\s*[\"'][^\"']+[\"']\s*\*/",
                    comment_text,
                )
                if not keep_magic:
                    for k in range(start, i):
                        if source[k] != "\n":
                            out[k] = " "
                # Keep the lexical goal so an inline block comment between an operand and `/`
                # (a /* c */ / b) does not turn division into a regex and swallow later code.
                continue
            if ch == "/" and lexical_goal.can_start_regex(source, i):
                # Regex bodies are data, not executable bundle syntax. Consume them as one token
                # and blank their bytes so code-looking import/route text cannot be detected.
                start = i
                i += 1
                in_class = False
                while i < n:
                    c = source[i]
                    if (
                        c == "\\"
                        and i + 1 < n
                        and not is_line_terminator(source[i + 1])
                    ):
                        i += 2
                        continue
                    if is_line_terminator(c):
                        lexical_goal.note_operand()
                        break                    # unterminated regex; stop to avoid runaway
                    if c == "[":
                        in_class = True
                    elif c == "]":
                        in_class = False
                    elif c == "/" and not in_class:
                        i += 1
                        lexical_goal.note_operand()
                        break
                    i += 1
                for k in range(start, i):
                    if not is_line_terminator(source[k]):
                        out[k] = " "
                continue
            if interp:
                # inside a ${ ... } interpolation: balance braces so the matching } returns to the
                # enclosing template (an object literal's own braces stay inside the interpolation).
                if ch == "{":
                    interp[-1] += 1
                elif ch == "}":
                    if interp[-1] == 0:
                        interp.pop()
                        ctx = "tpl"
                        lexical_goal.note_operand()
                        i += 1
                        continue
                    interp[-1] -= 1
            # ordinary code char (includes a division `/`)
            lexical_goal.observe_code_char(source, i)
            i += 1
        return "".join(out)

    @staticmethod
    def _looks_like_route(value: str) -> bool:
        """True if `value` is plausibly an app route -- not a file path, URL, or SVG/free text."""
        v = value.strip()
        if not v or " " in v or "\t" in v or "\\" in v:
            return False
        if v == "/" or re.fullmatch(r"/?\*+", v):
            return False                          # structural root/catch-all, not an actionable route
        if "://" in v or v.startswith("//"):
            return False                          # absolute/protocol-relative URL, not a route
        if _URI_SCHEME_PREFIX_RE.match(v):
            return False                          # node:path, mailto:, javascript: URIs
        if _NON_ROUTE_EXT_RE.search(v):
            return False                          # a file path, not a route
        if _SVG_PATH_DATA_RE.fullmatch(v):
            return False                          # compact SVG path data
        if not v.startswith("/") and v.endswith("-browserify"):
            return False                          # Node core-module polyfill package name
        return True

    @staticmethod
    def _build_line_index(source: str) -> list[int]:
        """Build offset-to-line lookup table. line_index[i] = line number at offset i (approx via newline positions)."""
        # Store the last code-point offset of each ECMAScript line terminator. CRLF contributes one
        # entry at LF, so bisect-based lookup counts the sequence exactly once.
        return [
            match.end() - 1
            for match in re.finditer(r"\r\n|\r|\n|\u2028|\u2029", source)
        ]

    @staticmethod
    def _offset_to_line(newline_offsets: list[int], offset: int) -> int:
        """Convert character offset to 1-based line number using binary search."""
        import bisect
        return bisect.bisect_right(newline_offsets, offset - 1) + 1

    def match(
        self,
        ir: IntermediateRepresentation,
        context: AnalysisContext,
    ) -> Iterator[RuleResult]:
        """Analyze chunks in IR."""
        source = context.source_content

        # Build line index once for all pattern searches
        newline_offsets = self._build_line_index(source)

        # DQ-D08: scan comment-masked source so commented-out config is not mis-detected. Same
        # length + newlines as the original, so `newline_offsets` still maps offsets to lines.
        # Dynamic imports use the selective mask, which retains only the exact
        # `/* webpackChunkName */` metadata grammar that scan depends on.
        masked = self._mask_comments(source, mask_block=True)
        masked_line = self._mask_comments(source, mask_block=False)

        # Find chunk patterns (bundler detection is implicit via pattern matching)
        yield from self._find_webpack_patterns(masked, context, newline_offsets)
        yield from self._find_vite_patterns(masked, context, newline_offsets)
        yield from self._find_route_patterns(masked, context, newline_offsets, ir)
        yield from self._find_dynamic_imports(masked_line, context, ir, newline_offsets)
        yield from self._find_chunk_route_mappings(masked, context, newline_offsets)
        yield from self._find_runtime_chunk_urls(masked, context, newline_offsets, ir)

    def _find_webpack_patterns(
        self, source: str, context: AnalysisContext, newline_offsets: list[int]
    ) -> Iterator[RuleResult]:
        """Find Webpack-specific chunk patterns."""
        for pattern, pattern_type in self.WEBPACK_PATTERNS:
            if pattern_type == "webpack_chunk_push":
                continue                          # runtime bootstrap telemetry, not an endpoint finding
            for match in re.finditer(pattern, source):
                line = self._offset_to_line(newline_offsets, match.start())
                value = match.group(1) if match.lastindex else match.group(0)

                # For public path, this reveals asset hosting location
                severity = Severity.INFO
                if pattern_type == "webpack_public_path":
                    severity = Severity.LOW

                yield RuleResult(
                    rule_id=self.id,
                    category=self.category,
                    severity=severity,
                    confidence=Confidence.HIGH,
                    title=f"Webpack: {pattern_type.replace('_', ' ').title()}",
                    description=f"Webpack chunk infrastructure detected: {value[:80]}",
                    extracted_value=value[:200],
                    value_type=pattern_type,
                    line=line,
                    column=0,
                    ast_node_type="Expression",
                    tags=["chunk", "webpack", pattern_type],
                    metadata={"evidence_basis": "text", "execution": "unverified"},
                )

    def _find_vite_patterns(
        self, source: str, context: AnalysisContext, newline_offsets: list[int]
    ) -> Iterator[RuleResult]:
        """Find Vite-specific patterns."""
        for pattern, pattern_type in self.VITE_PATTERNS:
            for match in re.finditer(pattern, source):
                line = self._offset_to_line(newline_offsets, match.start())

                yield RuleResult(
                    rule_id=self.id,
                    category=self.category,
                    severity=Severity.INFO,
                    confidence=Confidence.HIGH,
                    title=f"Vite: {pattern_type.replace('_', ' ').title()}",
                    description="Vite chunk infrastructure detected",
                    extracted_value=match.group(0)[:200],
                    value_type=pattern_type,
                    line=line,
                    column=0,
                    ast_node_type="Expression",
                    tags=["chunk", "vite", pattern_type],
                    metadata={"evidence_basis": "text", "execution": "unverified"},
                )

    @staticmethod
    def _authenticated_ast(
        ir: IntermediateRepresentation | None, source: str
    ) -> tuple[dict[str, Any], str] | None:
        """Return (Program AST, coordinate space) only when the parser sealed it to `source`."""
        ast = ir.raw_ast if ir is not None else None
        if not isinstance(ast, dict) or ast.get("type") != "Program":
            return None
        coordinate_space = authoritative_ast_source_coordinate_space(ast)
        sealed_digest = ast.get(AST_SOURCE_SHA256_METADATA_KEY)
        if coordinate_space is None or not isinstance(sealed_digest, str):
            return None
        digest = hashlib.sha256(source.encode("utf-8", errors="surrogatepass")).hexdigest()
        return (ast, coordinate_space) if digest == sealed_digest else None

    @classmethod
    def _locate_string_literals(
        cls,
        ir: IntermediateRepresentation | None,
        source: str,
        quote_offsets: list[int],
    ) -> dict[int, tuple[dict[str, Any], list[RouteAstLink]]]:
        """Map each source offset of an opening quote to its string Literal node and ancestors.

        One depth-first walk that skips every subtree whose source range holds no target, so the
        cost is bounded by the AST size (O(n)) and is usually far smaller. The ancestors are the
        (node, field, index) links nearest-first. An AST that is not sealed to `source` yields no
        locations, which keeps the caller on its text-only behavior.
        """
        authenticated = cls._authenticated_ast(ir, source) if quote_offsets else None
        if authenticated is None:
            return {}
        ast, coordinate_space = authenticated
        astral: list[int] = []
        if coordinate_space == "utf16_code_unit":
            astral = [match.start() for match in _ASTRAL_CHAR_RE.finditer(source)]
        targets = {offset + bisect_left(astral, offset): offset for offset in quote_offsets}
        ordered = sorted(targets)
        located: dict[int, tuple[dict[str, Any], list[RouteAstLink]]] = {}
        # Each stack entry carries its parent link (parent, field, index, grandparent link).
        stack: list[tuple[dict[str, Any], Any]] = [(ast, None)]
        while stack:
            node, link = stack.pop()
            span = node.get("range")
            if (
                isinstance(span, (list, tuple))
                and len(span) == 2
                and all(isinstance(bound, int) and not isinstance(bound, bool) for bound in span)
            ):
                position = bisect_left(ordered, span[0])
                if position >= len(ordered) or ordered[position] >= span[1]:
                    continue                      # no target quote inside this subtree
                if node.get("type") == "Literal" and span[0] in targets:
                    offset = targets[span[0]]
                    raw = node.get("raw")
                    if (
                        isinstance(node.get("value"), str)
                        and isinstance(raw, str)
                        and source.startswith(raw, offset)
                    ):
                        ancestors: list[RouteAstLink] = []
                        cursor = link
                        while cursor is not None:
                            parent, parent_field, parent_index, cursor = cursor
                            ancestors.append((parent, parent_field, parent_index))
                        located[offset] = (node, ancestors)
                    continue
            for child_field, child in node.items():
                if child_field in _AST_SKIPPED_FIELDS or child_field.startswith("_bundleinspector"):
                    continue
                if isinstance(child, dict):
                    if "type" in child:
                        stack.append((child, (node, child_field, None, link)))
                elif isinstance(child, list):
                    for index, item in enumerate(child):
                        if isinstance(item, dict) and "type" in item:
                            stack.append((item, (node, child_field, index, link)))
        return located

    @staticmethod
    def _is_non_route_path_option(ancestors: list[RouteAstLink]) -> bool:
        """True for a `path` property of an object that is provably not route configuration.

        socket.io/engine.io options (the transport handshake path; `is_socket_io_option_bag`,
        reported by the endpoint detector instead), cookie attribute objects (a cookie scope),
        Node core-module polyfill maps, and the init object of the global `fetch(url, init)`
        (fetch has no `path` member). Request-option objects of other HTTP clients are NOT
        excluded: their `path` is the request path and stays a location clue.
        """
        if len(ancestors) < 2 or ancestors[1][0].get("type") != "ObjectExpression":
            return False
        obj = ancestors[1][0]
        keys = _object_keys(obj)
        if {key.lower() for key in keys} & _ROUTE_RECORD_KEYS:
            return False
        if keys & _COOKIE_ATTRIBUTE_KEYS:
            return True
        if len((keys - {"path"}) & _NODE_CORE_MODULES) >= 2:
            return True
        holder: dict[str, Any] | None = None
        holder_field: str | None = None
        position: int | None = None
        if len(ancestors) >= 3:
            holder, holder_field, position = ancestors[2]
        if is_socket_io_option_bag(obj, holder if holder_field == "arguments" else None):
            return True
        if holder is None or holder_field != "arguments" or holder.get("type") != "CallExpression":
            return False
        callee = holder.get("callee")
        name = RouteDetector._callee_last_name(callee)
        if name != "fetch" or position != 1:
            return False
        if isinstance(callee, dict) and callee.get("type") == "Identifier":
            return True
        owner = callee.get("object") if isinstance(callee, dict) else None
        return bool(
            isinstance(callee, dict)
            and callee.get("type") == "MemberExpression"
            and not callee.get("computed")
            and isinstance(owner, dict)
            and owner.get("type") == "Identifier"
            and owner.get("name") in _GLOBAL_OWNERS
        )

    def _find_route_path_clues(
        self,
        source: str,
        context: AnalysisContext,
        newline_offsets: list[int],
        ir: IntermediateRepresentation | None,
        pattern: str,
    ) -> Iterator[RuleResult]:
        """Report `path:` clues; a route-record clue uses the record's occurrence identity.

        The engine collapses a `route_path` into the structural `client_route` that names the same
        occurrence (file, line, value). A `path` literal inside a route record is therefore
        reported at the record's start line and, when the nesting is conclusive, with the joined
        path the route detector emits for it (`users` under `/admin` -> `/admin/users`). The raw
        literal is kept in `raw_path`. Nothing is dropped when no structural route exists.
        """
        candidates = [
            match for match in re.finditer(pattern, source) if self._looks_like_route(match.group(1))
        ]
        located = self._locate_string_literals(
            ir,
            context.source_content,
            [match.start(1) - 1 for match in candidates],
        )
        projection_memo: dict[int, str | None] = {}
        for match in candidates:
            value = match.group(1)
            line = self._offset_to_line(newline_offsets, match.start())
            metadata: dict[str, Any] = {"evidence_basis": "text", "execution": "unverified"}
            site = located.get(match.start(1) - 1)
            if site is not None:
                literal, ancestors = site
                if self._is_non_route_path_option(ancestors):
                    continue
                occurrence = route_record_occurrence(literal, ancestors, projection_memo)
                if occurrence is not None:
                    line = occurrence.line or line
                    if occurrence.value != value:
                        metadata["raw_path"] = value
                        value = occurrence.value
            yield RuleResult(
                rule_id=self.id,
                category=self.category,
                severity=Severity.INFO,
                # DQ-D08: a bare `path:` string is weaker evidence than an explicit import()/lazy
                # target, so it is reported at MEDIUM.
                confidence=Confidence.MEDIUM,
                title=f"Path clue: {value[:50]}",
                description=f"Found route path: {value}",
                extracted_value=value,
                value_type="route_path",
                line=line,
                column=0,
                ast_node_type="Literal",
                tags=["chunk", "path-clue", "route_path"],
                metadata=metadata,
            )

    def _find_route_patterns(
        self,
        source: str,
        context: AnalysisContext,
        newline_offsets: list[int],
        ir: IntermediateRepresentation | None = None,
    ) -> Iterator[RuleResult]:
        """Find route configuration patterns."""
        for pattern, pattern_type in self.ROUTE_PATTERNS:
            if pattern_type == "route_path":
                yield from self._find_route_path_clues(
                    source, context, newline_offsets, ir, pattern
                )
                continue
            for match in re.finditer(pattern, source):
                value = match.group(1)

                line = self._offset_to_line(newline_offsets, match.start())

                # A module filename does not establish a route; the explicit lazy/page patterns
                # are stronger evidence than a bare `path:` clue, so they stay HIGH.
                yield RuleResult(
                    rule_id=self.id,
                    category=self.category,
                    severity=Severity.INFO,
                    confidence=Confidence.HIGH,
                    title=f"Module reference: {value[:50]}",
                    description=f"Found {pattern_type.replace('_', ' ')}: {value}",
                    extracted_value=value,
                    value_type=pattern_type,
                    line=line,
                    column=0,
                    ast_node_type="Literal",
                    tags=["chunk", "module-reference", pattern_type],
                    metadata={"evidence_basis": "text", "execution": "unverified"},
                )

    def _find_dynamic_imports(
        self,
        source: str,
        context: AnalysisContext,
        ir: IntermediateRepresentation,
        newline_offsets: list[int] | None = None,
    ) -> Iterator[RuleResult]:
        """Find dynamic import() patterns with chunk info."""
        if newline_offsets is None:
            newline_offsets = self._build_line_index(source)
        for pattern, pattern_type in self.IMPORT_PATTERNS:
            for match in re.finditer(pattern, source):
                line = self._offset_to_line(newline_offsets, match.start())

                if pattern_type == "webpack_named_chunk":
                    chunk_name = match.group(1)
                    import_path = match.group(2)
                    value = f"{chunk_name} -> {import_path}"
                else:
                    import_path = match.group(1)
                    chunk_name = ""
                    value = import_path

                yield RuleResult(
                    rule_id=self.id,
                    category=self.category,
                    severity=Severity.INFO,
                    confidence=Confidence.MEDIUM,
                    title=f"Dynamic Import: {value[:50]}",
                    description=f"Lazy-loaded module: {value}",
                    extracted_value=value,
                    value_type=pattern_type,
                    line=line,
                    column=0,
                    ast_node_type="ImportExpression",
                    tags=["chunk", "lazy", pattern_type],
                    metadata={
                        "chunk_name": chunk_name,
                        "import_path": import_path,
                        "evidence_basis": "text", "execution": "unverified",
                    },
                )

    def _find_chunk_route_mappings(
        self, source: str, context: AnalysisContext, newline_offsets: list[int] | None = None
    ) -> Iterator[RuleResult]:
        """Find chunk-to-route mappings in bundle manifests."""
        if newline_offsets is None:
            newline_offsets = self._build_line_index(source)
        for pattern, _pattern_type in self.CHUNK_ROUTE_PATTERNS:
            for match in re.finditer(pattern, source):
                value = match.group(1)
                line = self._offset_to_line(newline_offsets, match.start())

                yield RuleResult(
                    rule_id=self.id,
                    category=self.category,
                    severity=Severity.INFO,
                    confidence=Confidence.MEDIUM,
                    title=f"Chunk Module: {value}",
                    description="Module identifier in a chunk manifest; a URL route is not established.",
                    extracted_value=value,
                    value_type="chunk_module",
                    line=line,
                    column=0,
                    ast_node_type="Literal",
                    tags=["chunk", "module-reference"],
                    metadata={"chunk_id": value, "evidence_basis": "text", "execution": "unverified"},
                )

    def _find_runtime_chunk_urls(
        self,
        masked: str,
        context: AnalysisContext,
        newline_offsets: list[int],
        ir: IntermediateRepresentation | None,
    ) -> Iterator[RuleResult]:
        """Report every chunk script a production webpack runtime chunk map names (RT-04).

        The chunk-filename function is evaluated by `parser.bundle_runtime` (the same facts the
        scan's dependency frontier fetches): on the parser-sealed AST when there is one, else on
        the comment-masked text. Only rules that carry a webpack runtime owner (`X.u = fn`, or an
        expression led by the public path `X.p + ...`) are reported; a bare `{...}[id]` lookup
        function or an object of `.chunk.js` strings is not evidence of a chunk map.
        """
        markers = [
            (match.start(), "u" if match.group(1) else "p")
            for match in _RUNTIME_MARKER_RE.finditer(masked)
        ]
        if not markers:
            return
        source = context.source_content
        authenticated = self._authenticated_ast(ir, source)
        if authenticated is not None and not authenticated[0].get("regex_fallback"):
            ast, coordinate_space = authenticated
            facts = analyze_bundle_runtime(ast)
            evaluation = "syntax"
        else:
            ast, coordinate_space = None, ""
            facts = analyze_source_text(masked)
            evaluation = "text"
        rules = [rule for rule in facts.chunk_rules if rule.owner is not None]
        bounds = set(facts.truncated) & _CHUNK_MAP_BOUNDS
        located: dict[tuple[Any, ...], tuple[int, str]] = {}
        if rules and ast is not None:
            sites = self._runtime_rule_sites(
                ast, coordinate_space, source, [offset for offset, _kind in markers]
            )
            located = self._located_rule_lines(sites)
        marker_owners: list[str] | None = None
        placed: list[tuple[int, int, str, ChunkUrlRule]] = []
        for index, rule in enumerate(rules):
            site = located.get(self._rule_identity(rule))
            if site is None:
                if marker_owners is None:
                    marker_owners = [self._marker_owner(masked, offset) for offset, _kind in markers]
                line = self._fallback_rule_line(rule, markers, marker_owners, newline_offsets)
                site = (line, "Expression")
            placed.append((site[0], index, site[1], rule))
        placed.sort(key=lambda item: (item[0], item[1]))
        plans = [
            _ChunkMapPlan(line, node_type, rule, facts.ensure_chunk_ids)
            for line, _index, node_type, rule in placed
        ]
        seen: set[str] = set()
        if (
            sum(plan.id_count for plan in plans) <= _MAX_WEBPACK_CHUNK_FINDINGS
            and sum(len(plan.ids_of("ensure")) for plan in plans) <= _MAX_ENSURE_ID_CHUNK_FINDINGS
        ):
            # Every script is reported singly, in each rule's own id order.
            ensure_ids = frozenset(facts.ensure_chunk_ids)
            for plan in plans:
                public_paths = [path for path in facts.public_paths if path.owner == plan.rule.owner]
                for chunk_id, filename in plan.rule.filenames(facts.ensure_chunk_ids):
                    value, public_path_metadata = self._chunk_request_path(filename, public_paths)
                    if value in seen:
                        continue
                    seen.add(value)
                    yield self._runtime_chunk_result(
                        value=value,
                        chunk_id=chunk_id,
                        chunk_name=self._chunk_display_name(plan.names, chunk_id),
                        filename=filename,
                        # `filenames()` yields table ids, ids of `X.e(<id>)` calls (only for a
                        # rule that accepts ids it does not name), or one id-less constant.
                        id_source=(
                            "chunk_table" if chunk_id in plan.table_ids
                            else "ensure_call"
                            if plan.rule.accepts_unknown_ids and chunk_id in ensure_ids
                            else "constant"
                        ),
                        rule=plan.rule,
                        evaluation=evaluation,
                        line=plan.line,
                        node_type=plan.node_type,
                        public_path_metadata=public_path_metadata,
                    )
            if bounds:
                self._note_chunk_map_truncated(context, sorted(bounds))
            return
        reported = 0
        ensure_reported = 0
        # Named chunks of every runtime first, then the rest of each table, then call-site ids.
        for tier in ("named", "table", "ensure"):
            for plan in plans:
                for chunk_id in plan.ids_of(tier):
                    if reported >= _MAX_WEBPACK_CHUNK_FINDINGS or (
                        tier == "ensure" and ensure_reported >= _MAX_ENSURE_ID_CHUNK_FINDINGS
                    ):
                        break
                    row = plan.row(chunk_id, facts.public_paths, self._chunk_request_path)
                    plan.covered.add(chunk_id)
                    if row is None or row[0] in seen:
                        continue
                    value, filename, public_path_metadata = row
                    seen.add(value)
                    reported += 1
                    if tier == "ensure":
                        ensure_reported += 1
                    plan.samples.append(value)
                    yield self._runtime_chunk_result(
                        value=value,
                        chunk_id=chunk_id,
                        chunk_name=self._chunk_display_name(plan.names, chunk_id),
                        filename=filename,
                        id_source=plan.id_source(chunk_id),
                        rule=plan.rule,
                        evaluation=evaluation,
                        line=plan.line,
                        node_type=plan.node_type,
                        public_path_metadata=public_path_metadata,
                    )
        summarized = False
        for plan in plans:
            remaining = plan.id_count - len(plan.covered)
            if remaining <= 0:
                continue
            summarized = True
            yield self._runtime_chunk_map_result(
                plan, facts.public_paths, evaluation=evaluation, remaining=remaining,
            )
        if bounds or summarized:
            self._note_chunk_map_truncated(
                context,
                sorted(bounds) + (["findings"] if summarized else []),
                coverage_preserved=not bounds,
            )

    def _runtime_chunk_map_result(
        self,
        plan: _ChunkMapPlan,
        public_paths: tuple[PublicPath, ...],
        *,
        evaluation: str,
        remaining: int,
    ) -> RuleResult:
        """One `webpack_chunk_map` summary: every chunk script of one rule not reported singly."""
        samples = list(plan.samples)
        for chunk_id in plan.unreported_ids():
            if len(samples) >= _CHUNK_MAP_URL_SAMPLE:
                break
            row = plan.row(chunk_id, public_paths, self._chunk_request_path)
            if row is not None and row[0] not in samples:
                samples.append(row[0])
        samples = samples[:_CHUNK_MAP_URL_SAMPLE]
        template = _url_template(samples)
        public_path_metadata: dict[str, Any] = {}
        if samples:
            first = plan.first_filename(public_paths, self._chunk_request_path)
            if first is not None:
                public_path_metadata = first[2]
        names = [
            name for chunk_id, name in sorted(plan.names.items(), key=lambda item: item[0])
            if name and name != chunk_id
        ]
        metadata: dict[str, Any] = {
            "evidence_basis": "webpack_runtime",
            "evaluation": evaluation,
            "execution": "unverified",
            "aggregate": True,
            "chunk_id_count": plan.id_count,
            "reported_individually": plan.id_count - remaining,
            "summarized_chunk_ids": remaining,
            "chunk_id_sources": plan.source_counts(),
            "sample_urls": samples,
            "runtime_form": (
                "webpack4_script_src" if plan.rule.includes_public_path else "webpack5_chunk_filename"
            ),
        }
        if names:
            metadata["chunk_names"] = names[:_CHUNK_MAP_NAME_SAMPLE]
            if len(names) > _CHUNK_MAP_NAME_SAMPLE:
                metadata["chunk_names_truncated"] = True
        metadata.update(public_path_metadata)
        return RuleResult(
            rule_id=self.id,
            category=self.category,
            severity=Severity.INFO,
            confidence=Confidence.MEDIUM,
            title=f"Webpack Chunk Map: {plan.id_count} chunk ids -> {template[:100]}",
            description=(
                f"The webpack runtime chunk map names {plan.id_count} lazily loaded scripts; "
                f"{remaining} of them are summarized here ({template}). Bounded samples of their "
                "URLs and chunk names are in the metadata; the scan's dependency frontier still "
                "requests every script from the runtime itself."
            ),
            extracted_value=template,
            value_type=KIND_WEBPACK_CHUNK_MAP,
            line=plan.line,
            column=0,
            ast_node_type=plan.node_type,
            tags=["chunk", "webpack", "lazy", KIND_WEBPACK_CHUNK_MAP],
            metadata=metadata,
        )

    def _runtime_chunk_result(
        self,
        *,
        value: str,
        chunk_id: str,
        chunk_name: str,
        filename: str,
        id_source: str,
        rule: ChunkUrlRule,
        evaluation: str,
        line: int,
        node_type: str,
        public_path_metadata: dict[str, Any],
    ) -> RuleResult:
        """One `webpack_chunk` module reference (INFO): what the runtime requests for `chunk_id`."""
        label = f"{chunk_name} -> {value}" if chunk_name else value
        chunk_label = "every chunk" if id_source == "constant" else f"chunk {chunk_id}"
        if chunk_name:
            chunk_label += f" ({chunk_name})"
        metadata: dict[str, Any] = {
            "evidence_basis": "webpack_runtime",
            "evaluation": evaluation,
            "execution": "unverified",
            "chunk_id": chunk_id,
            "chunk_name": chunk_name,
            "chunk_filename": filename,
            "chunk_id_source": id_source,
            "runtime_form": (
                "webpack4_script_src" if rule.includes_public_path else "webpack5_chunk_filename"
            ),
        }
        metadata.update(public_path_metadata)
        return RuleResult(
            rule_id=self.id,
            category=self.category,
            severity=Severity.INFO,
            # The function is evaluated exactly; an id the runtime's own table names is the
            # strongest form. Ids taken from `X.e(<id>)` calls, a constant function and the
            # lexical fallback are one inference weaker.
            confidence=(
                Confidence.HIGH
                if evaluation == "syntax" and id_source == "chunk_table"
                else Confidence.MEDIUM
            ),
            title=f"Webpack Chunk: {label[:120]}",
            description=(
                f"The webpack runtime chunk map names this lazily loaded script for {chunk_label}: "
                f"{value}"
            ),
            extracted_value=value,
            value_type=KIND_WEBPACK_CHUNK,
            line=line,
            column=0,
            ast_node_type=node_type,
            tags=["chunk", "webpack", "lazy", KIND_WEBPACK_CHUNK],
            metadata=metadata,
        )

    @staticmethod
    def _note_chunk_map_truncated(
        context: AnalysisContext, bounds: list[str], *, coverage_preserved: bool = False,
    ) -> None:
        """Record that a bound shortened the chunk-script findings.

        A bundle_runtime bound (`chunk_ids`, `chunk_rules`) drops ids: coverage loss. The
        reporting bound alone (`findings`) only summarizes scripts in `webpack_chunk_map`
        findings while collection keeps every one: `coverage_preserved`.
        """
        event: dict[str, Any] = {
            "component": "chunk_analyzer",
            "reason": "webpack_chunk_map_truncated",
            "partial_results": True,
            "truncated": bounds,
            "limit": _MAX_WEBPACK_CHUNK_FINDINGS,
        }
        if coverage_preserved:
            event["coverage_preserved"] = True
        events = context.metadata.setdefault("analysis_incomplete", [])
        if isinstance(events, list) and event not in events:
            events.append(event)

    @staticmethod
    def _rule_identity(rule: ChunkUrlRule) -> tuple[Any, ...]:
        """The key bundle_runtime itself deduplicates rules by."""
        return (rule.expression, rule.owner, rule.includes_public_path)

    @staticmethod
    def _chunk_request_path(
        filename: str, public_paths: list[PublicPath]
    ) -> tuple[str, dict[str, Any]]:
        """The script path the runtime requests (`X.p + filename`) and how its prefix is known.

        One literal public path is applied exactly as webpack concatenates it. A path derived at
        run time (`auto`, `document.currentScript`), a missing one or several candidates leave the
        public-path-relative filename; an absolute filename is requested as written.
        """
        if _ABSOLUTE_SCRIPT_URL_RE.match(filename):
            return filename, {"public_path_kind": "absolute_filename"}
        literals = sorted({
            path.value for path in public_paths if path.kind == "literal" and path.value != "auto"
        })
        automatic = sorted({
            path.value if path.kind == "automatic" else ""
            for path in public_paths
            if path.kind == "automatic" or path.value == "auto"
        })
        if len(literals) == 1 and not automatic:
            return literals[0] + filename, {
                "public_path_kind": "literal",
                "public_path": literals[0],
            }
        if not literals and not automatic:
            return filename, {"public_path_kind": "unresolved"}
        if not literals and len(automatic) == 1:
            metadata: dict[str, Any] = {"public_path_kind": "automatic"}
            if automatic[0]:
                metadata["public_path_suffix"] = automatic[0]
            return filename, metadata
        ambiguous: dict[str, Any] = {
            "public_path_kind": "ambiguous",
            "public_path_candidates": literals,
        }
        if automatic:
            ambiguous["public_path_automatic"] = True
        return filename, ambiguous

    @staticmethod
    def _chunk_name_table(expression: tuple[Any, ...]) -> dict[str, str]:
        """Chunk id -> `[name]`, read from webpack's name codegen inside one chunk-filename rule.

        webpack writes `[name]` as `({id: name, ...}[id] || id)` when some chunk is unnamed, or as
        `(id === k ? name : id)` for a single named chunk. Only those shapes fall back to the id
        itself, so they cannot be a hash table; any other shape (for example a bare `{...}[id]`
        table, which may equally hold hashes) yields no names. The leftmost such table wins. One
        pass over the closed expression tree (`ChunkUrlRule.expression`).
        """
        stack: list[tuple[Any, ...]] = [expression]
        while stack:
            node = stack.pop()
            tag = node[0]
            if tag in ("or", "nc"):
                left, right = node[1], node[2]
                if right == ("id",) and left[0] == "map":
                    # JavaScript object literals keep the last duplicate key, like dict().
                    return {key: value for key, value in left[1] if value}
                stack.append(right)
                stack.append(left)
            elif tag == "case":
                branches, default = node[1], node[2]
                if default == ("id",) and branches and all(
                    test[0] == "eq" and value[0] == "lit" for test, value in branches
                ):
                    names: dict[str, str] = {}
                    for test, value in branches:
                        for key in test[1]:
                            if value[1]:
                                names.setdefault(key, value[1])  # the first matching branch wins
                    return names
                stack.append(default)
                stack.extend(value for _test, value in reversed(branches))
            elif tag == "cat":
                stack.extend(reversed(node[1]))
        return {}

    @staticmethod
    def _chunk_display_name(names: dict[str, str], chunk_id: str) -> str:
        name = names.get(chunk_id, "")
        return "" if name == chunk_id else name

    @staticmethod
    def _is_member_assignment(node: dict[str, Any], member: str) -> bool:
        """`<object>.<member> = ...` (a plain assignment to a non-computed member)."""
        if node.get("operator") != "=":
            return False
        left = node.get("left")
        if not isinstance(left, dict) or left.get("type") != "MemberExpression" or left.get("computed"):
            return False
        prop = left.get("property")
        return isinstance(prop, dict) and prop.get("type") == "Identifier" and prop.get("name") == member

    @staticmethod
    def _is_chunk_function_shape(node: dict[str, Any]) -> bool:
        """A function bundle_runtime can read as a chunk-filename function: one identifier
        parameter, not async/generator, and an expression body or `if (...) return ...;`
        statements that end in `return ...` (webpack <= 4 `jsonpScriptSrc`)."""
        if node.get("type") not in _FUNCTION_NODE_TYPES or node.get("async") or node.get("generator"):
            return False
        params = node.get("params")
        if (
            not isinstance(params, list)
            or len(params) != 1
            or not isinstance(params[0], dict)
            or params[0].get("type") != "Identifier"
        ):
            return False
        body = node.get("body")
        if not isinstance(body, dict):
            return False
        if body.get("type") != "BlockStatement":
            return True
        statements = body.get("body")
        if (
            not isinstance(statements, list)
            or not statements
            or len(statements) > _MAX_CHUNK_FUNCTION_STATEMENTS
        ):
            return False
        last = statements[-1]
        return (
            isinstance(last, dict)
            and last.get("type") == "ReturnStatement"
            and all(
                isinstance(statement, dict) and statement.get("type") == "IfStatement"
                for statement in statements[:-1]
            )
        )

    @classmethod
    def _is_runtime_rule_site(cls, node: dict[str, Any]) -> bool:
        """A node bundle_runtime turns into at most one owner-bearing chunk-filename rule:
        webpack 5 `X.u = fn`, the inline `script.src = X.p + ...`, or a chunk-function shape."""
        if node.get("type") == "AssignmentExpression":
            right = node.get("right")
            if not isinstance(right, dict):
                return False
            if right.get("type") in _FUNCTION_NODE_TYPES:
                return cls._is_member_assignment(node, "u")
            return right.get("type") == "BinaryExpression" and cls._is_member_assignment(node, "src")
        return cls._is_chunk_function_shape(node)

    @staticmethod
    def _node_line(node: dict[str, Any]) -> int:
        loc = node.get("loc")
        start = loc.get("start") if isinstance(loc, dict) else None
        line = start.get("line") if isinstance(start, dict) else None
        return line if isinstance(line, int) and not isinstance(line, bool) and line > 0 else 0

    @classmethod
    def _runtime_rule_sites(
        cls,
        ast: dict[str, Any],
        coordinate_space: str,
        source: str,
        marker_offsets: list[int],
    ) -> list[dict[str, Any]]:
        """Outermost rule-site nodes whose source range holds a runtime marker, in source order.

        A depth-first walk that skips every subtree whose range holds no marker and never
        descends into a site, so each AST node is visited at most once and the sites are
        disjoint (evaluating every site in isolation is linear in total, too).
        """
        astral: list[int] = []
        if coordinate_space == "utf16_code_unit":
            astral = [match.start() for match in _ASTRAL_CHAR_RE.finditer(source)]
        ordered = sorted({offset + bisect_left(astral, offset) for offset in marker_offsets})
        sites: list[tuple[int, int, int, dict[str, Any]]] = []
        stack: list[dict[str, Any]] = [ast]
        while stack:
            node = stack.pop()
            span = node.get("range")
            start = -1
            if (
                isinstance(span, (list, tuple))
                and len(span) == 2
                and all(isinstance(bound, int) and not isinstance(bound, bool) for bound in span)
            ):
                position = bisect_left(ordered, span[0])
                if position >= len(ordered) or ordered[position] >= span[1]:
                    continue                      # no marker inside this subtree
                start = span[0]
            if cls._is_runtime_rule_site(node):
                sites.append((cls._node_line(node), start, len(sites), node))
                continue
            for child_field, child in node.items():
                if child_field in _AST_SKIPPED_FIELDS or child_field.startswith("_bundleinspector"):
                    continue
                if isinstance(child, dict):
                    if "type" in child:
                        stack.append(child)
                elif isinstance(child, list):
                    for item in child:
                        if isinstance(item, dict) and "type" in item:
                            stack.append(item)
        sites.sort(key=lambda item: item[:3])
        return [node for _line, _start, _order, node in sites]

    @classmethod
    def _located_rule_lines(
        cls, sites: list[dict[str, Any]]
    ) -> dict[tuple[Any, ...], tuple[int, str]]:
        """Rule identity -> (line, node type) of the first site (in source order) defining it.

        Each site is evaluated on its own; a rule that needs facts from outside its site (a
        `[fullhash]` value assigned elsewhere) is not located here and falls back to the marker.
        """
        located: dict[tuple[Any, ...], tuple[int, str]] = {}
        for site in sites:
            line = cls._node_line(site)
            if line <= 0:
                continue
            node_type = str(site.get("type") or "Expression")
            for rule in analyze_bundle_runtime(site).chunk_rules:
                located.setdefault(cls._rule_identity(rule), (line, node_type))
        return located

    @staticmethod
    def _marker_owner(source: str, dot: int) -> str:
        """The identifier written directly before the `.` of a runtime marker (`t` in `t.u=`).

        Each scan covers only the whitespace and identifier in front of its own `.`, which no
        other marker shares, so owners for all markers cost one pass over the text.
        """
        end = dot
        while end > 0 and source[end - 1].isspace():
            end -= 1
        start = end
        while start > 0 and (source[start - 1].isalnum() or source[start - 1] in "_$"):
            start -= 1
        name = source[start:end]
        return name if name and not name[0].isdigit() else ""

    def _fallback_rule_line(
        self,
        rule: ChunkUrlRule,
        markers: list[tuple[int, str]],
        marker_owners: list[str],
        newline_offsets: list[int],
    ) -> int:
        """Line of the first marker of the rule's own form and owner (else of its owner, else the
        first marker) for a rule no AST site was matched to."""
        kind = "p" if rule.includes_public_path else "u"
        chosen: int | None = None
        for (offset, marker_kind), owner in zip(markers, marker_owners, strict=True):
            if owner != rule.owner:
                continue
            if marker_kind == kind:
                chosen = offset
                break
            if chosen is None:
                chosen = offset
        if chosen is None:
            chosen = markers[0][0]
        return self._offset_to_line(newline_offsets, chosen)

    def _path_to_route(self, import_path: str) -> str:
        """Infer route from import path."""
        # ./pages/Dashboard -> /dashboard
        # ./views/admin/Users -> /admin/users
        # ../components/Settings -> /settings

        # Remove relative prefix
        path = re.sub(r'^(?:\.\.?/)+', '', import_path)

        # Remove file extension
        path = re.sub(r'\.(tsx?|jsx?|vue|svelte)$', '', path)

        # Remove common prefixes (may be stacked, e.g. src/pages/...)
        changed = True
        while changed:
            changed = False
            for prefix in ("pages/", "views/", "routes/", "screens/", "components/", "src/"):
                if path.startswith(prefix):
                    path = path[len(prefix):]
                    changed = True
                    break

        if not path:
            return ""

        # Convert to route: PascalCase -> kebab-case (per segment)
        segments = path.split("/")
        segments = [re.sub(r'(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])', '-', seg).lower().replace("_", "-") for seg in segments]
        route = "/".join(segments).replace("\\", "/")

        # index -> /
        if route.endswith("/index"):
            route = route[:-6] or "/"
        elif route == "index":
            route = "/"

        return f"/{route}" if not route.startswith("/") else route

    def _chunk_id_to_route(self, chunk_id: str) -> str:
        """Convert webpack chunk ID to route path."""
        # src_pages_Dashboard -> /dashboard
        # src_views_admin_Users -> /admin/users

        # Split on underscores and slashes (chunk IDs use either separator)
        parts = re.split(r'[_/]', chunk_id)

        # Find the page/view starting point
        start_idx = 0
        for i, part in enumerate(parts):
            if part.lower() in ("pages", "views", "routes", "screens"):
                start_idx = i + 1
                break
        else:
            return ""

        if start_idx >= len(parts):
            return ""

        route_parts = parts[start_idx:]
        # Convert PascalCase parts to kebab-case (consistent with _path_to_route)
        route = "/".join(
            re.sub(r'(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])', '-', p).lower()
            for p in route_parts if p
        )

        return f"/{route}" if route else ""
