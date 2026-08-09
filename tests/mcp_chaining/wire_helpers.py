"""Assertions for actual privileged-MCP transport results."""

from __future__ import annotations

import json
from typing import Any

from bundleInspector.mcp_server.contract import ErrorEnvelope, SuccessEnvelope
from bundleInspector.mcp_server.contract.canonical import canonical_json_text


def structured_payload(result: Any) -> dict[str, Any]:
    """Return one result's structured payload after proving canonical text equivalence."""

    text = "".join(item.text for item in result.content if hasattr(item, "text"))
    assert isinstance(result.structuredContent, dict)
    assert json.loads(text) == result.structuredContent
    assert text == canonical_json_text(result.structuredContent)
    return result.structuredContent


def success_envelope(result: Any) -> SuccessEnvelope:
    assert result.isError is False
    return SuccessEnvelope.model_validate(structured_payload(result))


def success_data(result: Any) -> dict[str, Any]:
    return success_envelope(result).data


def error_envelope(result: Any) -> ErrorEnvelope:
    assert result.isError is True
    return ErrorEnvelope.model_validate(structured_payload(result))


def assert_closed_wire_output_schema(schema: dict[str, Any]) -> None:
    """Prove a served tool advertises one exact, recursively bounded envelope contract."""

    assert schema["discriminator"]["propertyName"] == "schema_version"
    assert len(schema["oneOf"]) == 2
    definitions = schema["$defs"]
    assert definitions["SuccessEnvelope"]["additionalProperties"] is False
    assert definitions["ErrorEnvelope"]["additionalProperties"] is False
    assert definitions["SuccessEnvelope"]["properties"]["schema_version"]["const"] == "mcp-ai-1"
    assert (
        definitions["ErrorEnvelope"]["properties"]["schema_version"]["const"]
        == "mcp-ai-error-1"
    )
    data = definitions["SuccessEnvelope"]["properties"]["data"]
    assert data.get("type") == "object"
    assert data.get("additionalProperties") is False
    assert data.get("properties")

    def visit(node: object) -> None:
        if isinstance(node, list):
            for item in node:
                visit(item)
            return
        if not isinstance(node, dict):
            return
        node_type = node.get("type")
        if node_type == "object" or "properties" in node or "additionalProperties" in node:
            additional = node.get("additionalProperties")
            assert additional is False or isinstance(additional, dict)
            assert isinstance(node.get("maxProperties"), int)
            if isinstance(additional, dict):
                assert isinstance(node.get("propertyNames", {}).get("maxLength"), int)
        elif node_type == "array":
            assert isinstance(node.get("maxItems"), int)
        elif node_type == "string":
            assert isinstance(node.get("maxLength"), int)
        elif node_type in {"integer", "number"}:
            assert isinstance(node.get("maximum"), int)
        for value in node.values():
            visit(value)

    visit(schema)
