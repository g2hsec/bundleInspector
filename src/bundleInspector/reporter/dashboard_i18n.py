"""Validated, packaged localization catalogs for the offline dashboard."""

from __future__ import annotations

import copy
import json
import re
from collections.abc import Mapping
from functools import lru_cache
from importlib.resources import files
from typing import Any, get_args

from bundleInspector.reporter.explain import BUILTIN_EXPLANATION_IDS, BUILTIN_FLOW_SOURCE_KINDS
from bundleInspector.storage.models import (
    FindingMeaning,
    OriginCandidateOutcome,
    OriginCandidateSource,
    ScanTarget,
    ServerCategory,
    ServerDmarcIssue,
    ServerEvidenceFamily,
    ServerEvidenceKind,
    ServerInfoReason,
    ServerLayer,
    ServerLevel,
    ServerNote,
    ServerProbeGroup,
    ServerProbeOutcome,
    ServerTakeoverState,
)

CATALOG_SCHEMA = 1
SUPPORTED_LOCALES = ("en", "ko")
_CATALOG_MAX_BYTES = 256 * 1024
_PLACEHOLDER_RE = re.compile(r"(?<!\{)\{([A-Za-z_][A-Za-z0-9_]*)\}(?!\})")
_FORBIDDEN_TEXT_RE = re.compile(r"</?script\b|<!--|-->", re.IGNORECASE)

SESSION8_RESERVED_KEYS = frozenset({"kpi.candidate_occurrences"})
_JS_MESSAGE_KEY_RE = re.compile(r'(?:msg|message)\("([^"]+)"')
_DYNAMIC_MESSAGE_KEYS = frozenset(
    {
        "app.title",
        "nav.targets",
        "nav.overview",
        "nav.server",
        "nav.findings",
        "nav.attack_surface",
        "nav.secrets",
        "nav.infrastructure",
        "nav.client_vulnerabilities",
        "nav.correlation",
        "nav.access_scoped",
        "graph.group_findings",
        "graph.status",
        "graph.status_refining",
        "graph.status_density",
        "graph.status_density_refining",
        "count.relations",
        *{f"severity.{value}" for value in ("info", "low", "medium", "high", "critical")},
        *{
            f"category.{value}"
            for value in (
                "endpoint",
                "secret",
                "config",
                "domain",
                "flag",
                "debug",
                "sink",
                "upload",
            )
        },
        *{f"confidence.{value}" for value in ("high", "medium", "low")},
        *{
            f"meaning.{namespace}.{value}"
            for namespace, field in (("kind", "kind"), ("execution", "execution"), ("impact", "security_impact"))
            for value in get_args(FindingMeaning.model_fields[field].annotation)
        },
        *{
            f"meaning.limit.{value}"
            for value in get_args(get_args(FindingMeaning.model_fields["limitations"].annotation)[0])
        },
        *{
            f"meaning.context.{value}"
            for value in get_args(get_args(FindingMeaning.model_fields["source_context_roles"].annotation)[0])
        },
        *{
            f"status.{value}"
            for value in ("confirmed_signal", "needs_review", "likely_noise", "demoted")
        },
        *{f"party.{value}" for value in ("first_party", "third_party", "unknown")},
        *{
            f"runtime.{value}"
            for value in ("both", "declared_only", "observed_only", "not_measured")
        },
        "sensitivity.hidden",
        "sensitivity.visible",
        *{
            f"targets.status.{value}"
            for value in get_args(ScanTarget.model_fields["status"].annotation)
        },
        *{f"server.category.{value}" for value in get_args(ServerCategory)},
        *{f"server.layer.{value}" for value in get_args(ServerLayer)},
        *{f"server.level.{value}" for value in get_args(ServerLevel)},
        *{f"server.level_meaning.{value}" for value in get_args(ServerLevel)},
        *{f"server.note.{value}" for value in get_args(ServerNote)},
        *{f"server.reason.{value}" for value in get_args(ServerInfoReason)},
        *{f"server.family.{value}" for value in get_args(ServerEvidenceFamily)},
        *{f"server.kind.{value}" for value in get_args(ServerEvidenceKind)},
        *{f"server.probe.{value}" for value in get_args(ServerProbeGroup)},
        *{f"server.outcome.{value}" for value in get_args(ServerProbeOutcome)},
        *{f"server.candidate_source.{value}" for value in get_args(OriginCandidateSource)},
        *{f"server.takeover_state.{value}" for value in get_args(ServerTakeoverState)},
        *{f"server.dmarc_issue.{value}" for value in get_args(ServerDmarcIssue)},
        *{f"server.candidate_outcome.{value}" for value in get_args(OriginCandidateOutcome)},
        *{f"server.lane.{value}" for value in ("static", "manifest", "download", "sourcemap", "headless", "script")},
    }
)
_PYTHON_MESSAGE_KEYS = frozenset(
    f"finding.explanation.{explanation_id}.{field}"
    for explanation_id in BUILTIN_EXPLANATION_IDS
    for field in ("why", "impact", "fix")
) | frozenset(f"flow.source.{source_kind}" for source_kind in BUILTIN_FLOW_SOURCE_KINDS)
_BUILTIN_DISPLAY_KEYS = frozenset(
    f"finding.type.{value_type}" for value_type in BUILTIN_EXPLANATION_IDS
) | frozenset(
    {
        "issue.code.rule_analysis_incomplete",
        "issue.code.report_persistence_failed",
        "issue.code.report_mcp_publication_unavailable",
    }
)


class DashboardCatalogError(ValueError):
    """Raised when a packaged or supplied catalog violates the presentation contract."""


CatalogMessage = str | dict[str, str]


def normalize_locale(value: str) -> str:
    """Normalize a configured artifact locale or raise for unsupported input."""
    if not isinstance(value, str):
        raise ValueError("dashboard locale must be a string")
    normalized = value.strip().lower().replace("_", "-")
    if normalized == "auto":
        return normalized
    primary = normalized.split("-", 1)[0]
    if primary in SUPPORTED_LOCALES:
        return primary
    raise ValueError("dashboard locale must resolve to en, ko, or auto")


def resolve_locale(value: object, browser_languages: tuple[str, ...] = ()) -> str:
    """Resolve runtime-like locale input deterministically, always ending at a supported locale."""
    try:
        normalized = normalize_locale(value) if isinstance(value, str) else "en"
    except ValueError:
        normalized = "en"
    if normalized != "auto":
        return normalized
    for candidate in browser_languages:
        try:
            resolved = normalize_locale(candidate)
        except ValueError:
            continue
        if resolved in SUPPORTED_LOCALES:
            return resolved
    return "en"


def _strict_json(content: str, *, locale: str) -> dict[str, Any]:
    def object_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in pairs:
            if key in result:
                raise DashboardCatalogError(f"duplicate catalog key for {locale}: {key}")
            result[key] = value
        return result

    try:
        value = json.loads(content, object_pairs_hook=object_pairs)
    except json.JSONDecodeError as exc:
        raise DashboardCatalogError(f"invalid catalog JSON for {locale}") from exc
    if not isinstance(value, dict):
        raise DashboardCatalogError(f"catalog root for {locale} must be an object")
    return value


def _message_placeholders(message: CatalogMessage, *, key: str, locale: str) -> set[str]:
    values: tuple[str, ...]
    if isinstance(message, str):
        values = (message,)
    elif (
        isinstance(message, dict)
        and set(message) == {"one", "other"}
        and all(isinstance(value, str) for value in message.values())
    ):
        values = (message["one"], message["other"])
    else:
        raise DashboardCatalogError(f"invalid message shape for {locale}:{key}")
    placeholder_sets: list[set[str]] = []
    for value in values:
        if _FORBIDDEN_TEXT_RE.search(value) or "<" in value or ">" in value:
            raise DashboardCatalogError(f"unsafe catalog text for {locale}:{key}")
        without_placeholders = _PLACEHOLDER_RE.sub("", value)
        if "{" in without_placeholders or "}" in without_placeholders:
            raise DashboardCatalogError(f"invalid placeholder syntax for {locale}:{key}")
        placeholder_sets.append(set(_PLACEHOLDER_RE.findall(value)))
    if len(placeholder_sets) == 2 and placeholder_sets[0] != placeholder_sets[1]:
        raise DashboardCatalogError(f"plural placeholder mismatch for {locale}:{key}")
    return placeholder_sets[0]


def validate_dashboard_catalogs(
    documents: Mapping[str, Mapping[str, Any]],
    *,
    used_keys: frozenset[str] = frozenset(),
    unused_allowlist: frozenset[str] = SESSION8_RESERVED_KEYS,
) -> dict[str, dict[str, CatalogMessage]]:
    """Validate schema, locale, key, plural, placeholder, and unused-key parity."""
    if set(documents) != set(SUPPORTED_LOCALES):
        raise DashboardCatalogError("catalog locale set mismatch")
    catalogs: dict[str, dict[str, CatalogMessage]] = {}
    placeholders: dict[str, dict[str, set[str]]] = {}
    message_kinds: dict[str, dict[str, type[Any]]] = {}
    for locale in SUPPORTED_LOCALES:
        document = documents[locale]
        if set(document) != {"schema", "locale", "messages"}:
            raise DashboardCatalogError(f"catalog schema fields mismatch for {locale}")
        if document["schema"] != CATALOG_SCHEMA or document["locale"] != locale:
            raise DashboardCatalogError(f"catalog identity mismatch for {locale}")
        messages = document["messages"]
        if not isinstance(messages, dict) or not messages:
            raise DashboardCatalogError(f"catalog messages missing for {locale}")
        if any(not isinstance(key, str) or not key for key in messages):
            raise DashboardCatalogError(f"invalid message key for {locale}")
        typed_messages: dict[str, CatalogMessage] = {}
        placeholders[locale] = {}
        message_kinds[locale] = {}
        for key, raw_message in messages.items():
            if not isinstance(raw_message, (str, dict)):
                raise DashboardCatalogError(f"invalid message value for {locale}:{key}")
            message = raw_message
            placeholders[locale][key] = _message_placeholders(
                message,
                key=key,
                locale=locale,
            )
            message_kinds[locale][key] = type(message)
            typed_messages[key] = message
        catalogs[locale] = typed_messages

    english_keys = set(catalogs["en"])
    if set(catalogs["ko"]) != english_keys:
        raise DashboardCatalogError("catalog key parity mismatch")
    for key in sorted(english_keys):
        if message_kinds["en"][key] is not message_kinds["ko"][key]:
            raise DashboardCatalogError(f"catalog message-kind mismatch: {key}")
        if placeholders["en"][key] != placeholders["ko"][key]:
            raise DashboardCatalogError(f"catalog placeholder parity mismatch: {key}")
    missing = used_keys - english_keys
    if missing:
        raise DashboardCatalogError(f"catalog is missing used keys: {sorted(missing)}")
    unused = english_keys - used_keys - unused_allowlist
    if unused:
        raise DashboardCatalogError(f"catalog contains unregistered unused keys: {sorted(unused)}")
    return catalogs


@lru_cache(maxsize=1)
def dashboard_js_message_keys() -> frozenset[str]:
    """Inventory static JS message calls plus explicitly bounded dynamic enum keys."""
    root = files("bundleInspector.reporter.dashboard") / "assets" / "js"
    keys = set(_DYNAMIC_MESSAGE_KEYS | _PYTHON_MESSAGE_KEYS | _BUILTIN_DISPLAY_KEYS)
    for resource in root.iterdir():
        if resource.name.endswith(".js"):
            keys.update(
                key
                for key in _JS_MESSAGE_KEY_RE.findall(resource.read_text(encoding="utf-8"))
                if not key.endswith(".")
            )
    return frozenset(keys)


@lru_cache(maxsize=1)
def load_dashboard_catalogs() -> dict[str, dict[str, CatalogMessage]]:
    """Load and validate the two packaged catalogs."""
    documents: dict[str, dict[str, Any]] = {}
    root = files("bundleInspector.reporter.dashboard") / "locales"
    for locale in SUPPORTED_LOCALES:
        content = (root / f"{locale}.json").read_bytes()
        if not content or len(content) > _CATALOG_MAX_BYTES:
            raise DashboardCatalogError(f"catalog size invalid for {locale}")
        try:
            decoded = content.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise DashboardCatalogError(f"catalog encoding invalid for {locale}") from exc
        documents[locale] = _strict_json(decoded, locale=locale)
    return validate_dashboard_catalogs(documents, used_keys=dashboard_js_message_keys())


def build_i18n_contract(default_locale: str) -> dict[str, Any]:
    """Return one isolated copy suitable for the dashboard view-model JSON island."""
    return {
        "schema": CATALOG_SCHEMA,
        "default_locale": normalize_locale(default_locale),
        "supported_locales": list(SUPPORTED_LOCALES),
        "catalogs": copy.deepcopy(load_dashboard_catalogs()),
    }


def translate(
    key: str,
    *,
    locale: object = "en",
    params: Mapping[str, object] | None = None,
    count: int | float | None = None,
    catalogs: Mapping[str, Mapping[str, CatalogMessage]] | None = None,
) -> str:
    """Translate with locale -> English -> key fallback and strict named placeholders."""
    selected = resolve_locale(locale)
    available = catalogs or load_dashboard_catalogs()
    english = available.get("en", {})
    message = available.get(selected, {}).get(key, english.get(key, key))
    if isinstance(message, dict):
        message = message["one" if count == 1 else "other"]
    if not isinstance(message, str):
        return key
    values = dict(params or {})
    if count is not None:
        values.setdefault("count", count)
    try:
        return message.format_map(values)
    except (KeyError, ValueError):
        english_message = english.get(key, key)
        if isinstance(english_message, dict):
            english_message = english_message["one" if count == 1 else "other"]
        try:
            return str(english_message).format_map(values)
        except (KeyError, ValueError):
            return key
