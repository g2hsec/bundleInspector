"""Five small questions a GraphQL endpoint answers in the words of its engine.

Only an endpoint the browser of this scan already called is asked, and no question reads data.
"""

from __future__ import annotations

import json
import re
from typing import TYPE_CHECKING, Any
from urllib.parse import urlsplit

from bundleInspector.core.runtime_observation import canonical_origin_identity
from bundleInspector.core.server_info.probes.plan import NotApplicable
from bundleInspector.core.text_decode import loads_json_text

if TYPE_CHECKING:
    from bundleInspector.core.server_info.probes.plan import OriginProbe

QUESTIONS = (
    ("Q1", "query{__typename}"), ("Q2", "query @skip{__typename}"), ("Q3", "queryy{__typename}"),
    ("Q4", "query @deprecated{__typename}"), ("Q5", ""),
)
MAX_VALUES = 8
MAX_ERRORS = 4
_ENDPOINT = re.compile(r"/(?:graphql|gql)/?$", re.IGNORECASE)
_HEADERS = (("Content-Type", "application/json"), ("Accept", "application/json"))


def endpoint_of(probe: OriginProbe) -> str | None:
    """The first endpoint in the order of their addresses, without query."""
    found = {url.partition("?")[0] for _, url in probe.runner.requests}
    return next((
        url for url in sorted(found)
        if canonical_origin_identity(url) == probe.origin and _ENDPOINT.search(urlsplit(url).path)
        and probe.runner.refuse(url) is None), None)


def answer_values(name: str, text: str) -> list[str] | None:
    """What an answer says, as ``<question> <place> <text>``; ``None`` if it is not GraphQL."""
    try:
        document = loads_json_text(text)
    except (ValueError, RecursionError):
        return None
    if not isinstance(document, dict) or not {"data", "errors", "syntaxError"} & set(document):
        return None
    found = []
    data = document.get("data")
    if isinstance(data, dict) and isinstance(data.get("__typename"), str):
        found.append(f"{name} data.__typename {data['__typename']}")
    if "data" in document:
        found.append(f"{name} data")
    extensions = document.get("extensions")
    found += [f"{name} extensions {key}" for key in sorted(extensions)[:2]] if isinstance(extensions, dict) else []
    if isinstance(document.get("syntaxError"), str):
        found.append(f"{name} syntaxError {document['syntaxError']}")
    errors = document.get("errors")
    for error in errors[:MAX_ERRORS] if isinstance(errors, list) else []:
        found += _error_values(name, error)
    return list(dict.fromkeys(found))[:MAX_VALUES]


def _error_values(name: str, error: Any) -> list[str]:
    if not isinstance(error, dict):
        return []
    found = [f"{name} errors.message {error['message']}"] if isinstance(error.get("message"), str) else []
    details = error.get("extensions")
    code = details.get("code") if isinstance(details, dict) else None
    return [*found, f"{name} errors.extensions.code {code}"] if isinstance(code, str) else found


async def engine(probe: OriginProbe) -> bool:
    url = endpoint_of(probe)
    if url is None or any(
            verdict.level is not None and probe.catalog.products[product].slot == "graphql_engine"
            for (_, product), verdict in probe.verdicts()[0].items()):
        raise NotApplicable
    answered = False
    for name, query in QUESTIONS:
        seen = await probe.fetch(
            url, _HEADERS, method="POST", content=json.dumps({"query": query}).encode("ascii"))
        answered = answered or seen.reply.status is not None
        values = answer_values(name, seen.page.text) if seen.page is not None else None
        if values is None or seen.reply.status in {401, 403}:
            break
        named = {identifier for value in values for identifier in probe.add(seen, "graphql", value)}
        named |= probe.joint("graphql")
        if any("family_only" not in probe.catalog.signatures[identifier].notes for identifier in named):
            break
    return answered
