"""A source clue must not acquire request authority in downstream consumers."""

import pytest

from bundleInspector.core.finding_semantics import (
    is_fuzzable_path_finding,
    is_network_request_finding,
    is_replayable_http_finding,
    is_route_inventory_finding,
)
from bundleInspector.storage.models import Category, Confidence, Evidence, Finding, Severity


def finding(value_type, value="/api/items", **metadata):
    return Finding(
        rule_id="endpoint-detector", category=Category.ENDPOINT, severity=Severity.INFO,
        confidence=Confidence.HIGH, title="Source observation", value_type=value_type,
        extracted_value=value, metadata=metadata,
        evidence=Evidence(file_url="fixture.js", file_hash="source", line=1),
    )


@pytest.mark.parametrize("value_type", ["api_path", "full_url", "url", "endpoint", "relative_url"])
def test_literal_location_is_inventory_not_an_http_request(value_type):
    item = finding(value_type)
    assert is_fuzzable_path_finding(item), "Preserve the discovered path clue"
    assert not is_network_request_finding(item)
    assert not is_replayable_http_finding(item)


def test_request_site_retains_request_semantics():
    item = finding("api_endpoint", function="fetch", method="GET")
    assert is_network_request_finding(item)
    assert is_replayable_http_finding(item)


def test_route_definition_is_not_a_request():
    item = finding("client_route", framework="react-router")
    assert is_route_inventory_finding(item)
    assert is_fuzzable_path_finding(item)
    assert not is_network_request_finding(item)


def test_websocket_is_network_surface_but_not_http():
    item = finding("websocket_url", "wss://example.test/socket")
    assert is_network_request_finding(item)
    assert not is_replayable_http_finding(item)


@pytest.mark.parametrize("value_type", ["route_path", "chunk_route", "nextjs_page"])
def test_path_patterns_and_module_names_are_not_route_definitions(value_type):
    item = finding(value_type)
    assert not is_route_inventory_finding(item)
    assert not is_network_request_finding(item)
    assert item.meaning.kind == ("module_reference" if value_type == "nextjs_page" else "string_clue")
    assert is_fuzzable_path_finding(item) is (value_type != "nextjs_page")
