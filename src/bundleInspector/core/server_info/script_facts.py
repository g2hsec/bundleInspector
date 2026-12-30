"""What one script tells about the software of its page. It runs in the analysis workers.

The result is a small summary of names; the catalogue is compared with it in the main process. No
value of a finding, no host name and no query of an address becomes part of it.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from typing import TYPE_CHECKING, Any

from bundleInspector.core.analysis_deadline import deadline_checkpoint
from bundleInspector.core.url_utils import safe_urlparse

if TYPE_CHECKING:
    from bundleInspector.normalizer.sourcemap import SourceMapInfo
    from bundleInspector.storage.models import Finding, IntermediateRepresentation

SCHEMA = 1
MAX_SIGNALS = 64
MAX_PACKAGES = 256
MAX_SEARCHED_CHARS = 8 * 1024 * 1024
MAX_SOURCES = 20_000
MAX_PER_PREFIX = 4
_BANNER_CHARS = 4096

# Names nothing else uses, so who owns them does not matter. The parser keeps a name as a property
# (`window.X`), as a variable, or as text (`window["X"]`).
GLOBALS = (
    "__NEXT_DATA__", "__next_f", "webpackJsonp", "__NUXT__", "__NUXT_DATA__", "__NUXT_JSONP__",
    "__remixContext", "__remixManifest", "__remixRouteModules",
    "__reactRouterContext", "__reactRouterManifest", "__reactRouterRouteModules",
    "___webpackCompilationHash", "_$HY", "$_TSR", "__vite__mapDeps", "__vitePreload",
    "TURBOPACK", "TURBOPACK_NEXT_CHUNK_URLS", "TURBOPACK_WORKER_LOCATION",
    "__VUE__", "__VUE_DEVTOOLS_GLOBAL_HOOK__", "wpApiSettings", "livewireScriptConfig", "xeVid",
    "g5_url", "g5_bbs_url", "g5_is_member", "g5_bo_table", "g5_cookie_domain",
)
_PREFIXES = {"webpackChunk": re.compile(r"webpackChunk([\w$@.-]{0,64})", re.ASCII),
             "__sveltekit_": re.compile(r"__sveltekit_([\w$@.-]{1,64})", re.ASCII)}
# Fixed texts that are not names; the catalogue compares its patterns with these texts.
TEXTS = (
    "self.__next_f=", "self.__next_f.push(", "$_TSR", "$tsr-stream-boundary",
    "reactjs.org/docs/error-decoder", "https://react.dev/errors/", "react.element", "react.transitional.element",
    "jQuery.extend(Drupal.settings,", "Ocp-Apim-Subscription-Key", "/wp-admin/admin-ajax.php",
    "current_mid", "default_url", "request_uri",
)
FINDING_TYPES = frozenset({
    "firebase_database_url", "firebase_storage_url", "google_oauth_client", "sentry_dsn", "auth0_domain",
    "stripe_publishable_key", "twilio_account_sid", "twilio_api_key_sid", "newrelic_browser_key",
    "actuator_endpoint", "phpinfo_endpoint", "server_status_endpoint",
})
# Kinds of route findings: what the finding is about, and the name of the signal.
ROUTE_MARKS = {("kind", "next_rewrite"): "next_rewrite", ("framework", "angular"): "angular_router"}
HOST_SUFFIXES = ("supabase.co",)
NAMESPACES = frozenset({"_N_E"})

_VERSION = r"(\d{1,4}\.\d{1,4}\.\d{1,4}(?:-[a-z0-9.]{1,16})?)"
_JQUERY_BANNER = re.compile(r"/\*[!*]?\s{0,8}(?:!\s{0,4})?\*?\s{0,4}jQuery (?:JavaScript Library )?v" + _VERSION, re.ASCII)
_NEXT_OBJECT = re.compile(
    r"\b(?:window|self|globalThis)\.next\s{0,4}=\s{0,4}\{\s{0,16}version\s{0,4}(?::\s{0,4}(?:[\"']" + _VERSION
    + r"[\"']|([A-Za-z_$][\w$]{0,63}))\s{0,4})?[,}]", re.ASCII)
_NAMESPACE = re.compile(r"^webpack://([A-Za-z0-9_@.-]{1,64})/", re.ASCII)
_PACKAGE = re.compile(r"node_modules/((?:@[a-z0-9][a-z0-9._-]{0,63}/)?[a-z0-9][a-z0-9._-]{0,127})/", re.ASCII)
_PNPM = re.compile(
    r"node_modules/\.pnpm/((?:@[a-z0-9._-]{1,64}\+)?[a-z0-9._-]{1,128})@(\d{1,4}\.\d{1,4}\.\d{1,4}[A-Za-z0-9.-]{0,32})",
    re.ASCII)

Signal = tuple[str, str, str | None, int | None]


def package_of(source: str) -> tuple[str, str | None] | None:
    """The package an original source belongs to; only a pnpm path tells its version."""
    text = source[-1024:]
    pnpm = _PNPM.search(text)
    if pnpm:
        return pnpm.group(1).replace("+", "/"), pnpm.group(2)
    names = _PACKAGE.findall(text)
    return (names[-1], None) if names else None


def _names(ir: IntermediateRepresentation, content: str) -> Iterable[Signal]:
    texts = {literal.value: literal.line for literal in ir.string_literals if len(literal.value) <= 80}
    tables: tuple[Mapping[str, Any], ...] = (ir.identifiers, ir.property_names, texts)
    for name in GLOBALS:
        if any(name in table for table in tables):
            yield "global", name, None, texts.get(name)
    for prefix, pattern in _PREFIXES.items():
        # The text decides first: going through every name of a large bundle is not free.
        if prefix in content:
            found = {match.group(1) for table in tables for name in table
                     if name.startswith(prefix) and (match := pattern.fullmatch(name))}
            for rest in sorted(found)[:MAX_PER_PREFIX]:
                yield "global_prefix", prefix, rest, texts.get(prefix + rest)


def _next_version(content: str) -> tuple[str, int] | None:
    """`window.next = {version: "15.3.1", ...}`; a bundler may keep the version in a variable."""
    if ".next" not in content:
        return None
    for match in _NEXT_OBJECT.finditer(content):
        if match.group(1):
            return match.group(1), match.start()
        name = match.group(2) or "version"
        assigned = set(re.findall(
            r"(?<![\w$.])" + re.escape(name) + r"\s{0,4}=\s{0,4}[\"']" + _VERSION + r"[\"']", content, re.ASCII))
        if len(assigned) == 1:
            return assigned.pop(), match.start()
    return None


def _texts(content: str) -> Iterable[Signal]:
    def line(position: int) -> int:
        return content.count("\n", 0, position) + 1

    banner = _JQUERY_BANNER.search(content, 0, _BANNER_CHARS)
    if banner:
        yield "banner", "jquery", banner.group(1), line(banner.start())
    version = _next_version(content)
    if version:
        yield "version", "next", version[0], line(version[1])
    for text in TEXTS:
        deadline_checkpoint()
        position = content.find(text)
        if position >= 0:
            yield "text", text, None, line(position)


def _hosts(ir: IntermediateRepresentation) -> Iterable[Signal]:
    waiting = set(HOST_SUFFIXES)
    for literal in ir.string_literals:
        value = literal.value
        for suffix in [suffix for suffix in waiting if suffix in value and "//" in value[:8]]:
            host = (safe_urlparse(value[:2048]).hostname or "").rstrip(".")
            if host == suffix or host.endswith("." + suffix):
                waiting.discard(suffix)
                yield "host_suffix", suffix, None, literal.line


def _sources(sourcemap: SourceMapInfo | None) -> tuple[list[Signal], list[Signal], bool]:
    """Bundler namespaces and packages of the original sources, as they are named in the map."""
    maps = [] if sourcemap is None else [sourcemap]
    sources: list[str] = []
    while maps and len(sources) <= MAX_SOURCES:
        current = maps.pop()
        sources += current.sources
        maps += [section.sourcemap for section in current.sections]
    names, packages = set(), set()
    for number, source in enumerate(sources[:MAX_SOURCES]):
        if number % 1000 == 0:
            deadline_checkpoint()
        namespace = _NAMESPACE.match(source)
        if namespace and namespace.group(1) in NAMESPACES:
            names.add(namespace.group(1))
        found = package_of(source)
        if found:
            packages.add(found)
    ordered = sorted(packages, key=lambda item: (item[0], item[1] or ""))
    return (
        [("source_namespace", name, None, None) for name in sorted(names)],
        [("source_package", name, version, None) for name, version in ordered[:MAX_PACKAGES]],
        len(sources) > MAX_SOURCES or len(ordered) > MAX_PACKAGES,
    )


def _finding_kinds(findings: Iterable[Finding]) -> set[str]:
    kinds = set()
    for finding in findings:
        if finding.value_type in FINDING_TYPES:
            kinds.add(finding.value_type)
        kinds.update(mark for (key, value), mark in ROUTE_MARKS.items() if finding.metadata.get(key) == value)
    return kinds


def technology_summary(
    content: str, ir: IntermediateRepresentation, findings: Iterable[Finding], sourcemap: SourceMapInfo | None,
) -> dict[str, Any] | None:
    """The signals of one script in a fixed order, or ``None`` when there are none.

    ``AnalysisDeadlineReached`` ends it when the script has used up its time.
    """
    deadline_checkpoint()
    searched = content[:MAX_SEARCHED_CHARS]
    namespaces, packages, truncated = _sources(sourcemap)
    signals: list[Signal] = [
        *_names(ir, searched), *_texts(searched), *(("finding", name, None, None) for name in sorted(_finding_kinds(findings))),
        *_hosts(ir), *namespaces,
    ]
    if not signals and not packages:
        return None
    return {
        "schema": SCHEMA, "partial": bool(ir.partial),
        "truncated": truncated or len(content) > len(searched) or len(signals) > MAX_SIGNALS,
        "signals": [{"kind": kind, "name": name, "value": value, "line": line}
                    for kind, name, value, line in [*signals[:MAX_SIGNALS], *packages]],
    }


def signal_values(summary: Mapping[str, Any]) -> dict[str, dict[str, None]]:
    """Catalogue fields and the values of a summary, in its order."""
    values: dict[str, dict[str, None]] = {}
    for signal in summary["signals"]:
        kind, name, value = signal["kind"], signal["name"], signal["value"]
        joined = name if value is None else f"{name}{value}" if kind == "global_prefix" else f"{name} {value}"
        values.setdefault(f"script:{kind}", {})[joined] = None
    return values
