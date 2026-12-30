"""Worker-only ParseResult reuse bound to the existing authenticated job store.

Only parsing is substituted. Source/map validation, IR construction, rules and
checkpoint publication keep their existing owners and ordering.
"""

from __future__ import annotations

import hashlib
import importlib.metadata
import json
import os
import re
import subprocess
import sys
from collections.abc import Iterator
from contextlib import AbstractContextManager, ExitStack, contextmanager
from contextvars import ContextVar
from pathlib import Path
from typing import TYPE_CHECKING, Any, TypeGuard

import structlog

from bundleInspector.core import text_decode
from bundleInspector.core.performance_metrics import record_counter_observation
from bundleInspector.parser import js_parser, js_string_codec, native_acorn, tree_sitter_backend
from bundleInspector.parser.js_parser import JSParser, ParseResult
from bundleInspector.parser.language import LanguageHint

if TYPE_CHECKING:
    from bundleInspector.config import Config
    from bundleInspector.storage.artifact_store import ArtifactStore
    from bundleInspector.storage.models import JSAsset
    from bundleInspector.storage.parse_cache import ParseCacheIdentity, ProtectedParseCache

logger = structlog.get_logger(__name__)
_HASH = re.compile(r"[0-9a-f]{64}\Z")
_ACTIVE_BOUND_PARSER: ContextVar[CachedWorkerParser | None] = ContextVar(
    "active_bound_cache_parser", default=None,
)
_NATIVE_PARSE = JSParser.parse
_PARSER_METHODS = {
    name: getattr(JSParser, name) for name, value in vars(JSParser).items() if callable(value)
}
_BACKEND_FUNCTIONS = tuple(
    (module, name, value)
    for module in (js_parser, js_string_codec, native_acorn, tree_sitter_backend, text_decode)
    for name, value in vars(module).items()
    if callable(value) and getattr(value, "__module__", None) == module.__name__
)
_BACKEND_MODULES = tuple(
    (module, name, getattr(module, name, None))
    for module, names in (
        (js_parser, ("esprima", "pyjsparser", "ESPRIMA_AVAILABLE", "PYJSPARSER_AVAILABLE")),
        (tree_sitter_backend, ("_tree_sitter", "_javascript_grammar", "_typescript_grammar")),
    )
    for name in names
)
_EXTERNAL_CALLABLES = tuple(
    (owner, name, getattr(owner, name))
    for owner, names in (
        (getattr(js_parser, "esprima", None), ("parse", "parseScript", "parseModule")),
        (getattr(getattr(js_parser, "pyjsparser", None), "PyJsParser", None), ("parse",)),
        (tree_sitter_backend._tree_sitter, ("Parser", "Language")),
        (getattr(tree_sitter_backend._tree_sitter, "Parser", None), ("parse",)),
        (tree_sitter_backend._javascript_grammar, ("language",)),
        (tree_sitter_backend._typescript_grammar, ("language_typescript", "language_tsx")),
    )
    if owner is not None
    for name in names
    if hasattr(owner, name)
)


def _digest(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def _json_digest(value: object) -> str:
    return _digest(json.dumps(value, sort_keys=True, separators=(",", ":")).encode())


def _module_digest(path: Path) -> str:
    # Code identity is bounded and computed once per worker initialization.
    with path.open("rb") as source:
        body = source.read(8 * 1024 * 1024 + 1)
    if len(body) > 8 * 1024 * 1024:
        raise ValueError("parse_cache_engine_identity_unavailable")
    return _digest(body)


def _native_environment() -> tuple[bool, str, str]:
    return (
        native_acorn.native_parser_enabled(),
        _digest(os.environ.get("NODE_OPTIONS", "").encode("utf-8", "surrogatepass")),
        _digest(os.environ.get("NODE_PATH", "").encode("utf-8", "surrogatepass")),
    )


def _native_identity() -> dict[str, str | bool]:
    enabled = native_acorn.native_parser_enabled()
    available = native_acorn.native_parser_available() if enabled else False
    result: dict[str, str | bool] = {"enabled": enabled, "available": available}
    if not available:
        result["reason"] = native_acorn.native_parser_availability_reason()
        return result
    executable = native_acorn._node_executable
    if not executable:
        raise ValueError("parse_cache_native_identity_unavailable")
    probe = subprocess.run(
        [
            executable,
            "-e",
            "const fs=require('fs'),c=require('crypto');"
            "const p=require.resolve('acorn',{paths:[process.argv[1]]});"
            "process.stdout.write(JSON.stringify({node:process.version,arch:process.arch,"
            "platform:process.platform,acorn:require(p).version,"
            "entry:c.createHash('sha256').update(fs.readFileSync(p)).digest('hex')}));",
            str(native_acorn._SCRIPT.parent),
        ],
        capture_output=True, text=True, encoding="utf-8", timeout=5,
    )
    if probe.returncode or not 0 < len(probe.stdout) <= 4096:
        raise ValueError("parse_cache_native_identity_unavailable")
    data = json.loads(probe.stdout)
    if (
        type(data) is not dict
        or set(data) != {"node", "arch", "platform", "acorn", "entry"}
        or any(type(value) is not str or not value for value in data.values())
        or _HASH.fullmatch(data["entry"]) is None
    ):
        raise ValueError("parse_cache_native_identity_unavailable")
    result.update(data)
    return result


def _engine_identity() -> tuple[str, str, str, str]:
    parser_dir = Path(js_parser.__file__).parent
    files = {
        name: _module_digest(parser_dir / name)
        for name in (
            "js_parser.py", "js_string_codec.py", "lexical_context.py",
            "tree_sitter_backend.py", "native_acorn.py", "acorn_parse.js",
        )
    }
    decoder = _module_digest(Path(text_decode.__file__))
    packages: dict[str, str] = {}
    for name, available in (
        ("esprima", js_parser.ESPRIMA_AVAILABLE),
        ("pyjsparser", js_parser.PYJSPARSER_AVAILABLE),
        ("regex", True),
        ("tree-sitter", tree_sitter_backend._tree_sitter is not None),
        ("tree-sitter-javascript", tree_sitter_backend._javascript_grammar is not None),
        ("tree-sitter-typescript", tree_sitter_backend._typescript_grammar is not None),
    ):
        packages[name] = importlib.metadata.version(name) if available else "unavailable"
    version = _json_digest({"packages": packages, "python": list(sys.version_info[:3])})
    engine = _json_digest({
        "files": files, "decoder": decoder, "version": version,
        "cache_runtime": _module_digest(Path(__file__)),
    })
    coordinate = ":".join((
        str(js_string_codec.JS_STRING_CODEC_VERSION),
        str(js_string_codec.AST_SOURCE_COORDINATE_METADATA_VERSION),
        files["js_string_codec.py"],
    ))
    return engine, version, decoder, coordinate


def _known_parser(parser: JSParser) -> bool:
    return (
        type(parser) is JSParser
        and getattr(parser.parse, "__func__", None) is _NATIVE_PARSE
        and set(vars(parser)) <= {"tolerant", "partial_on_error", "temp_dir", "_parser"}
        and parser._parser in {"esprima", "pyjsparser", "regex"}
        and all(getattr(JSParser, name) is value for name, value in _PARSER_METHODS.items())
        and all(getattr(module, name) is value for module, name, value in _BACKEND_FUNCTIONS)
        and all(getattr(module, name, None) is value for module, name, value in _BACKEND_MODULES)
        and all(getattr(owner, name, None) is value for owner, name, value in _EXTERNAL_CALLABLES)
    )


class CachedWorkerParser:
    """Keep one exact parser and substitute only authenticated ParseResults."""

    def __init__(self, parser: JSParser, config: Config, cache: ProtectedParseCache) -> None:
        self._parser = parser
        self._config = config
        self._cache = cache
        self._binding: tuple[str, str] | None = None
        self._engine, self._version, self._normalization, self._coordinates = _engine_identity()
        self._native = _native_identity()
        self._native_environment = _native_environment()
        self._native_state = (native_acorn._available, native_acorn._node_executable)

    def __getattr__(self, name: str) -> Any:
        return getattr(self._parser, name)

    @contextmanager
    def bind(self, raw_hash: str, normalized_hash: str, content: bytes) -> Iterator[None]:
        previous = self._binding
        self._binding = None
        token = _ACTIVE_BOUND_PARSER.set(None)
        try:
            if (
                type(raw_hash) is str and _HASH.fullmatch(raw_hash)
                and type(normalized_hash) is str and _HASH.fullmatch(normalized_hash)
                and type(content) is bytes and _digest(content) == normalized_hash
            ):
                self._binding = (raw_hash, normalized_hash)
                _ACTIVE_BOUND_PARSER.set(self)
            yield
        finally:
            _ACTIVE_BOUND_PARSER.reset(token)
            self._binding = previous

    def _identity(self, source: str, language_hint: str | None) -> ParseCacheIdentity | None:
        from bundleInspector.storage.parse_cache import ParseCacheIdentity

        if (
            self._binding is None or type(source) is not str
            or language_hint not in (None, *tree_sitter_backend.SUPPORTED_LANGUAGE_HINTS)
            or not _known_parser(self._parser)
            or _native_environment() != self._native_environment
            or (native_acorn._available, native_acorn._node_executable) != self._native_state
        ):
            return None
        options = {
            f"config.{name}": value
            for name, value in self._config.parser.model_dump(mode="json").items()
        }
        options.update({
            "actual.tolerant": self._parser.tolerant,
            "actual.partial_on_error": self._parser.partial_on_error,
            "actual.selected_parser": self._parser._parser,
            "actual.temp_dir": _digest(str(self._parser.temp_dir).encode("utf-8", "surrogatepass")),
            "tree_sitter.availability": tree_sitter_backend.tree_sitter_availability_reason(),
            "native.node_options": self._native_environment[1],
            "native.node_path": self._native_environment[2],
            **{f"native.{name}": value for name, value in self._native.items()},
        })
        budgets = {
            f"{prefix}.{name}": value
            for prefix, module in (
                ("parser", JSParser), ("tree_sitter", tree_sitter_backend),
                ("coordinate", js_string_codec), ("native", native_acorn),
            )
            for name, value in vars(module).items()
            # An unsupported budget must bypass reuse, not disappear from the key.
            # ParseCacheIdentity validates exact integers before any cache read.
            if name.startswith("MAX_") or "TIMEOUT" in name
        }
        return ParseCacheIdentity(
            raw_source_sha256=self._binding[0],
            normalized_source_sha256=self._binding[1],
            parsed_source_sha256=_digest(source.encode("utf-8", "surrogatepass")),
            language=language_hint or "auto",
            parser_backend="bundleinspector-js-parser",
            parser_version=self._version,
            parser_options=options,
            normalization_revision=self._normalization,
            coordinate_revision=self._coordinates,
            engine_fingerprint=self._engine,
            budgets=budgets,
        )

    def _stable_result(self, result: object, language_hint: str | None) -> TypeGuard[ParseResult]:
        if (
            type(result) is not ParseResult or result.success is not True
            or type(result.ast) is not dict or not result.ast or result.partial
            or result.completeness != "complete" or result.errors
            or result.capability_gaps or result.truncation_reasons
        ):
            return False
        if language_hint is not None:
            preferred = f"tree-sitter-{language_hint}"
        elif self._native["available"]:
            preferred = "acorn"
        elif self._parser._parser in {"esprima", "pyjsparser"}:
            preferred = self._parser._parser
        else:
            return False
        return result.parser_used == preferred

    def parse(self, source: str, *, language_hint: LanguageHint | None = None) -> ParseResult:
        if (
            not self._config.performance.parse_cache_enabled
            or self._parser.text_analysis_reason(source) is not None
        ):
            # IR-only reuse still needs exact parser identity and source binding,
            # but must not consume or produce the optional parse cache. A source that is read as
            # text (`parser.text_mode`) must not get a full tree from it.
            return self._parser.parse(source, language_hint=language_hint)
        with ExitStack() as leases:
            identity = None
            try:
                identity = self._identity(source, language_hint)
                cached = self._cache.get(identity) if identity is not None else None
                if identity is not None and not self._stable_result(cached, language_hint):
                    cached = leases.enter_context(self._cache.build_lease(identity))
                if self._stable_result(cached, language_hint):
                    record_counter_observation(
                        "protected_parse_cache.cache", hits=0, misses=0, bypasses=0,
                        reuses=1, evictions=0,
                    )
                    return cached
            except MemoryError:
                raise
            except Exception:
                # An optional optimization is never evidence that parsing completed.
                identity = None
            result = self._parser.parse(source, language_hint=language_hint)
            if identity is not None and self._stable_result(result, language_hint):
                try:
                    self._cache.put(identity, result)
                except MemoryError:
                    raise
                except Exception:
                    pass
            return result


def worker_parser(
    config: Config, artifacts: ArtifactStore | None,
) -> JSParser | CachedWorkerParser:
    parser = JSParser.from_parser_config(config.parser, temp_dir=config.temp_dir)
    if (
        config.performance.execution != "isolated"
        or not (
            config.performance.parse_cache_enabled or config.performance.ir_cache_enabled
            or getattr(config.performance, "static_cache_enabled", False)
        )
        or artifacts is None
    ):
        return parser
    try:
        from bundleInspector.storage.parse_cache import ProtectedParseCache

        cache = ProtectedParseCache(
            artifacts,
            max_entry_bytes=config.performance.parse_cache_entry_mib * 1024 * 1024,
            quota_bytes=config.performance.parse_cache_quota_mib * 1024 * 1024,
            max_entries=config.performance.parse_cache_max_entries,
        )
        return CachedWorkerParser(parser, config, cache)
    except MemoryError:
        raise
    except Exception:
        logger.debug("parse_cache_bypassed", reason="cache_identity_or_storage_unavailable")
        return parser


@contextmanager
def bind_parser_source(
    parser: object, raw_hash: str, normalized_hash: str, content: bytes,
) -> Iterator[None]:
    if type(parser) is CachedWorkerParser:
        with parser.bind(raw_hash, normalized_hash, content):
            yield
    else:
        token = _ACTIVE_BOUND_PARSER.set(None)
        try:
            yield
        finally:
            _ACTIVE_BOUND_PARSER.reset(token)


def bind_parser_asset(parser: object, asset: JSAsset) -> AbstractContextManager[None]:
    return bind_parser_source(
        parser, asset.content_hash, asset.normalized_hash or asset.content_hash, asset.content,
    )


def ir_cache_access(
    parser: object, parsed: ParseResult, source: str, language_hint: str | None,
) -> tuple[ProtectedParseCache, ParseCacheIdentity] | None:
    """Return task-local cache access only while the known source binding is active.

    The IR adapter additionally checks the full ordered AST graph and its own
    implementation identity. This grants no source or Finding authority.
    """
    if (
        type(parser) is not CachedWorkerParser
        or parser._config.performance.execution != "isolated"
        or not parser._config.performance.ir_cache_enabled
        or not parser._stable_result(parsed, language_hint)
    ):
        return None
    try:
        identity = parser._identity(source, language_hint)
        return (parser._cache, identity) if identity is not None else None
    except MemoryError:
        raise
    except Exception:
        return None


def static_cache_access(
    source: str, language_hint: str | None,
) -> tuple[ProtectedParseCache, ParseCacheIdentity] | None:
    """Return only current-task storage/identity; this grants no source authority."""
    parser = _ACTIVE_BOUND_PARSER.get()
    if (
        type(parser) is not CachedWorkerParser
        or parser._config.performance.execution != "isolated"
        or not getattr(parser._config.performance, "static_cache_enabled", False)
    ):
        return None
    identity = parser._identity(source, language_hint)
    return (parser._cache, identity) if identity is not None else None
