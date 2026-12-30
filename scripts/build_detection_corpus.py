"""Build the deterministic synthetic release-gate corpus.

All credential-shaped values are nonfunctional synthetic fixtures. The generated assets are kept
under ``tests/corpus/generated`` and are safe to rebuild in place.
"""

from __future__ import annotations

import argparse
import base64
import json
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_ROOT = REPO_ROOT / "tests" / "corpus"
CORPUS_SOURCE_SUFFIXES = frozenset({".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts"})


def _base64_ascii(value: str) -> str:
    return base64.b64encode(value.encode("ascii")).decode("ascii")


def _base36(value: int, width: int) -> str:
    alphabet = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"
    encoded = ""
    current = value
    while current:
        current, remainder = divmod(current, len(alphabet))
        encoded = alphabet[remainder] + encoded
    return (encoded or "0").rjust(width, "0")[-width:]


def _write_asset(root: Path, relative: str, lines: list[str]) -> str:
    path = root / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
    return relative.replace("\\", "/")


def _case(
    case_id: str,
    asset: str,
    *,
    labels: list[dict[str, object]],
    evaluated_categories: list[str],
    negative_opportunities: dict[str, int] | None = None,
    forbidden: list[dict[str, object]] | None = None,
    evaluated_subtypes: dict[str, list[str]] | None = None,
    semantic_group: str = "",
    tags: list[str] | None = None,
    language: str = "javascript",
    parser_expectation: str = "full_ast",
    graph: dict[str, object] | None = None,
    must_not_be_partial: bool = True,
) -> dict[str, object]:
    result: dict[str, object] = {
        "case_id": case_id,
        "asset": asset,
        "language": language,
        "parser_expectation": parser_expectation,
        "labels": labels,
        "forbidden": forbidden or [],
        "evaluated_categories": evaluated_categories,
        "negative_opportunities": negative_opportunities or {},
        "completeness": {"must_not_be_partial": must_not_be_partial},
        "tags": tags or [],
    }
    if evaluated_subtypes:
        result["evaluated_subtypes"] = evaluated_subtypes
    if semantic_group:
        result["semantic_group"] = semantic_group
    if graph:
        result["graph"] = graph
    return result


def build_corpus(root: Path) -> tuple[int, int]:
    root = root.resolve()
    generated = root / "generated"
    generated.mkdir(parents=True, exist_ok=True)
    cases: list[dict[str, object]] = []

    known_secret_lines: list[str] = []
    known_secret_labels: list[dict[str, object]] = []
    for index in range(125):
        value = f"AKIA{index:016d}"
        known_secret_lines.append(f'const syntheticAwsKey{index:03d} = "{value}";')
        known_secret_labels.append(
            {
                "category": "secret",
                "subtype": "aws_access_key",
                "value": value,
                "line": index + 1,
            }
        )
    known_asset = _write_asset(root, "generated/secret_known_positive.js", known_secret_lines)
    cases.append(
        _case(
            "secret-known-provider-positive",
            known_asset,
            labels=known_secret_labels,
            evaluated_categories=["secret"],
            evaluated_subtypes={"secret": ["aws_access_key"]},
            tags=["known-provider", "synthetic-invalid-credentials"],
        )
    )

    generic_secret_lines: list[str] = []
    generic_secret_labels: list[dict[str, object]] = []
    for index in range(125):
        value = f"aX9bY2cZmN4pQ7rT8sV1wU3x{_base36(index, 5)}"
        generic_secret_lines.append(f'const syntheticOpaqueToken{index:03d} = "{value}";')
        generic_secret_labels.append(
            {
                "category": "secret",
                "subtype": "potential_secret",
                "value": value,
                "line": index + 1,
            }
        )
    generic_asset = _write_asset(root, "generated/secret_generic_positive.js", generic_secret_lines)
    cases.append(
        _case(
            "secret-generic-positive",
            generic_asset,
            labels=generic_secret_labels,
            evaluated_categories=["secret"],
            evaluated_subtypes={"secret": ["potential_secret"]},
            tags=["generic-entropy", "synthetic-invalid-credentials"],
        )
    )

    secret_negative_lines = [
        f'const componentLabel{index:03d} = "checkout button label number {index:03d}";'
        for index in range(500)
    ]
    secret_negative_asset = _write_asset(
        root, "generated/secret_negative.js", secret_negative_lines
    )
    cases.append(
        _case(
            "secret-category-negative",
            secret_negative_asset,
            labels=[],
            evaluated_categories=["secret"],
            evaluated_subtypes={"secret": ["aws_access_key", "potential_secret"]},
            negative_opportunities={
                "secret": 500,
                "secret/aws_access_key": 500,
                "secret/potential_secret": 500,
            },
            tags=["category-negative", "finite-opportunities"],
        )
    )

    endpoint_lines: list[str] = []
    endpoint_labels: list[dict[str, object]] = []
    endpoint_forbidden: list[dict[str, object]] = []
    for index in range(100):
        value = f"/api/corpus/items/{index:03d}"
        endpoint_lines.append(f'fetch("{value}", {{method: "GET"}});')
        endpoint_labels.append(
            {
                "category": "endpoint",
                "value": value,
                "method": "GET",
                "line": index + 1,
            }
        )
    encoded_endpoint_rows = (
        (
            "/api/corpus/encoded/direct",
            lambda encoded: f'fetch(atob("{encoded}"),{{method:"GET"}});',
        ),
        (
            "/api/corpus/encoded/parameter",
            lambda encoded: (
                "function decodeCorpusEndpoint(value){return atob(value)}"
                f'fetch(decodeCorpusEndpoint("{encoded}"),{{method:"GET"}});'
            ),
        ),
        (
            "/api/corpus/encoded/array",
            lambda encoded: (
                f'const encodedCorpusEndpoints=["{encoded}"];'
                'fetch(atob(encodedCorpusEndpoints[0]),{method:"GET"});'
            ),
        ),
        (
            "/api/corpus/encoded/object",
            lambda encoded: (
                f'const encodedCorpusEndpointMap={{admin:"{encoded}"}};'
                'fetch(atob(encodedCorpusEndpointMap.admin),{method:"GET"});'
            ),
        ),
        (
            "/api/corpus/encoded/optional",
            lambda encoded: f'fetch(atob?.("{encoded}"),{{method:"GET"}});',
        ),
    )
    for value, render in encoded_endpoint_rows:
        encoded = _base64_ascii(value)
        endpoint_lines.append(render(encoded))
        line = len(endpoint_lines)
        endpoint_labels.append(
            {
                "category": "endpoint",
                "subtype": "api_endpoint",
                "value": value,
                "method": "GET",
                "line": line,
            }
        )
        endpoint_forbidden.append(
            {
                "category": "secret",
                "subtype": "potential_secret",
                "value": encoded,
                "line": line,
            }
        )
    credential_value = "QWxwaGE5eFZhcmlhbnQ3S2V5MjlQ"
    decoded_credential_endpoint = f"/api/corpus/encoded/credential?access_token={credential_value}"
    redacted_credential_endpoint = "/api/corpus/encoded/credential?access_token=***redacted***"
    encoded_credential_endpoint = _base64_ascii(decoded_credential_endpoint)
    endpoint_lines.append(f'fetch(atob("{encoded_credential_endpoint}"),{{method:"GET"}});')
    credential_line = len(endpoint_lines)
    endpoint_labels.extend(
        [
            {
                "category": "endpoint",
                "subtype": "api_endpoint",
                "value": decoded_credential_endpoint,
                "method": "GET",
                "line": credential_line,
            },
            {
                "category": "secret",
                "subtype": "potential_secret",
                "value": encoded_credential_endpoint,
                "line": credential_line,
            },
        ]
    )
    endpoint_forbidden.extend(
        [
            {
                "category": "endpoint",
                "subtype": "api_endpoint",
                "value": redacted_credential_endpoint,
                "line": credential_line,
            },
            {
                "category": "secret",
                "subtype": "potential_secret",
                "value": credential_value,
                "line": credential_line,
            },
        ]
    )
    # F-03 §13: URLs composed from the page location. A page-location read is a known value
    # (F03 §5), so these requests and base URL definitions disclose no coverage loss and stay
    # in this hard-zero case. Framework request shapes (Ext.Direct, `$.ajax`, `Ext.Ajax`, a
    # `NX.direct.api` member path) read globals this file does not define; their F03-4/5/7
    # semantics are covered by `tests/test_rules/test_location_composed_urls.py`.
    def location_row(line: str, subtype: str, value: str, method: str = "") -> None:
        endpoint_lines.append(line)
        label: dict[str, object] = {
            "category": "endpoint",
            "subtype": subtype,
            "value": value,
            "line": len(endpoint_lines),
        }
        if method:
            label["method"] = method
        endpoint_labels.append(label)

    for index in range(25):
        location_row(
            f'fetch(location.origin + "/api/corpus/location/{index:03d}", {{method: "GET"}});',
            "api_endpoint", f"${{location.origin}}/api/corpus/location/{index:03d}", "GET",
        )
    for index in range(10):
        location_row(
            'fetch(window.location.protocol + "//" + window.location.host + '
            f'"/rest/corpus/{index:03d}", {{method: "POST"}});',
            "api_endpoint", f"${{location.origin}}/rest/corpus/{index:03d}", "POST",
        )
    for index in range(10):
        location_row(
            f'var corpusApiBase{index:03d} = location.origin + "/api/corpus/base/{index:03d}";',
            "base_url", f"${{location.origin}}/api/corpus/base/{index:03d}",
        )
    for index in range(5):
        location_row(
            f'var corpusDocumentUrl{index:03d} = location.href.split("#")[0] + "?corpus={index:03d}";',
            "base_url", f"${{location.documentUrl}}?corpus={index:03d}",
        )
    for index in range(5):
        location_row(
            f"var corpusHostUrl{index:03d} = "
            f"`${{location.protocol}}//${{location.hostname}}:${{location.port}}/corpus{index:03d}`;",
            "base_url", f"${{location.origin}}/corpus{index:03d}",
        )
    endpoint_negative_count = sum(item["category"] == "endpoint" for item in endpoint_forbidden)
    secret_negative_count = sum(item["category"] == "secret" for item in endpoint_forbidden)
    endpoint_asset = _write_asset(root, "generated/endpoint_positive.js", endpoint_lines)
    cases.append(
        _case(
            "endpoint-http-positive",
            endpoint_asset,
            labels=endpoint_labels,
            forbidden=endpoint_forbidden,
            evaluated_categories=["endpoint", "secret"],
            evaluated_subtypes={
                "endpoint": ["api_endpoint", "base_url"],
                "secret": ["potential_secret"],
            },
            negative_opportunities={
                "endpoint": endpoint_negative_count,
                "endpoint/api_endpoint": endpoint_negative_count,
                "secret": secret_negative_count,
                "secret/potential_secret": secret_negative_count,
            },
            tags=[
                "encoded-static-endpoint", "fetch", "hard-zero", "location-composed",
                "request-contract",
            ],
        )
    )

    contract_lines: list[str] = []
    contract_labels: list[dict[str, object]] = []
    for index in range(125):
        value = f"/api/contracts/{index:03d}?page={index}"
        contract_lines.append(
            f'fetch("{value}", {{method:"DELETE",headers:{{Authorization:"Bearer synthetic",'
            f'"X-Corpus":"case-{index:03d}"}},body:JSON.stringify({{item:"value-{index:03d}"}})}});'
        )
        contract_labels.append(
            {
                "category": "endpoint",
                "subtype": "api_endpoint",
                "value": value,
                "method": "DELETE",
                "line": index + 1,
                "contract": {
                    "method": "DELETE",
                    "headers": {"X-Corpus": f"case-{index:03d}"},
                    "auth": {"scheme": "bearer", "in": "header"},
                    "query_params": {"page": str(index)},
                    "body": {"kind": "json", "shape": {"item": "string"}},
                },
            }
        )
    contract_asset = _write_asset(root, "generated/endpoint_contract_positive.js", contract_lines)
    cases.append(
        _case(
            "endpoint-request-contract-positive",
            contract_asset,
            labels=contract_labels,
            evaluated_categories=["endpoint"],
            evaluated_subtypes={"endpoint": ["api_endpoint"]},
            tags=["method", "headers", "auth", "query", "body"],
        )
    )

    route_lines: list[str] = []
    route_labels: list[dict[str, object]] = []
    for index in range(125):
        value = f"/app/routes/{index:03d}"
        route_lines.append(
            f'const routes{index:03d}=[{{path:"{value}",component:Page{index:03d}}}];'
        )
        route_labels.append(
            {
                "category": "endpoint",
                "subtype": "client_route",
                "value": value,
                "line": index + 1,
            }
        )
    route_lines.extend(
        [
            'const Pages={Admin:"/catalog/object/admin",Settings:"/catalog/object/settings"};',
            "const PATHS=Object.freeze("
            '{Audit:"/catalog/frozen/audit",Billing:"/catalog/frozen/billing"});',
        ]
    )
    route_labels.extend(
        [
            {
                "category": "endpoint",
                "subtype": "client_route",
                "value": "/catalog/object/admin",
                "line": 126,
            },
            {
                "category": "endpoint",
                "subtype": "client_route",
                "value": "/catalog/object/settings",
                "line": 126,
            },
            {
                "category": "endpoint",
                "subtype": "client_route",
                "value": "/catalog/frozen/audit",
                "line": 127,
            },
            {
                "category": "endpoint",
                "subtype": "client_route",
                "value": "/catalog/frozen/billing",
                "line": 127,
            },
        ]
    )
    route_asset = _write_asset(root, "generated/route_positive.js", route_lines)
    cases.append(
        _case(
            "route-positive",
            route_asset,
            labels=route_labels,
            evaluated_categories=["endpoint"],
            evaluated_subtypes={"endpoint": ["client_route"]},
            tags=["generic-router", "route-template"],
        )
    )

    endpoint_negative_lines = [
        f'const staticAsset{index:03d} = "/assets/icons/icon-{index:03d}.svg";'
        for index in range(500)
    ]
    endpoint_negative_forbidden: list[dict[str, object]] = []
    encoded_state_negative_rows = (
        (
            "/api/corpus/encoded/call-mutated",
            lambda encoded: f"atob.call=()=>'/not-api';fetch(atob.call(null,\"{encoded}\"));",
        ),
        (
            "/api/corpus/encoded/bind-mutated",
            lambda encoded: (
                "atob.bind=()=>()=>'/not-api';"
                "const mutatedBoundAtob=atob.bind(null);"
                f'fetch(mutatedBoundAtob("{encoded}"));'
            ),
        ),
        (
            "/api/corpus/encoded/stale-array",
            lambda encoded: (
                f"const values=[atob(\"{encoded}\")];values[0]='/assets/not-api.js';fetch(values[0]);"
            ),
        ),
        (
            "/api/corpus/encoded/eval-optional-poison",
            lambda encoded: f'eval?.("var atob=value=>value");fetch(atob?.("{encoded}"));',
        ),
    )
    for value, render in encoded_state_negative_rows:
        endpoint_negative_lines.append(render(_base64_ascii(value)))
        endpoint_negative_forbidden.append(
            {
                "category": "endpoint",
                "subtype": "api_endpoint",
                "value": value,
                "line": len(endpoint_negative_lines),
            }
        )
    # F-03 §13 item 9: path words and page-location text that are not URLs, and a shadowed
    # `location` that is never the page's.
    endpoint_negative_lines.extend([
        *(f'const serviceName{index:03d} = "service";' for index in range(100)),
        *(f'const modeName{index:03d} = "service/extdirect";' for index in range(50)),
        *(f"const pageLabel{index:03d} = location.origin;" for index in range(50)),
        *(
            f'const searchQuery{index:03d} = location.search + "&page={index:03d}";'
            for index in range(50)
        ),
        *(
            f'var apiNotice{index:03d} = location.origin + " is not allowed ({index:03d})";'
            for index in range(50)
        ),
        *(
            f"function shadowedLocation{index:03d}(location) "
            "{ var apiBaseUrl = location.origin; return apiBaseUrl; }"
            for index in range(50)
        ),
    ])
    endpoint_negative_asset = _write_asset(
        root, "generated/endpoint_negative.js", endpoint_negative_lines
    )
    cases.append(
        _case(
            "endpoint-category-negative",
            endpoint_negative_asset,
            # The replacement decoder really returns /not-api to native fetch.
            # The later eval still leaves a native request with an unresolved URL.
            # Neither is evidence for any of the forbidden decoded API paths.
            labels=[
                {"category": "endpoint", "subtype": "api_endpoint", "value": "/not-api",
                 "method": "GET", "line": 501},
                {"category": "endpoint", "subtype": "api_endpoint", "value": "${dynamic}",
                 "method": "GET", "line": 504},
            ],
            forbidden=endpoint_negative_forbidden,
            evaluated_categories=["endpoint"],
            evaluated_subtypes={"endpoint": ["api_endpoint", "base_url"]},
            negative_opportunities={
                "endpoint": len(endpoint_negative_lines),
                "endpoint/api_endpoint": len(endpoint_negative_lines),
                "endpoint/base_url": len(endpoint_negative_lines),
            },
            tags=[
                "atob-static-state",
                "category-negative",
                "finite-opportunities",
                "location-composed",
                "shadowing",
                "static-assets",
            ],
        )
    )


    route_negative_lines = [
        f'const navigationLabel{index:03d}="settings breadcrumb {index:03d}";'
        for index in range(500)
    ]
    route_negative_lines.extend(
        [
            "var AppNavigation;(function(AppNavigation){"
            'AppNavigation["Admin"]="/catalog/dynamic/admin-v1";'
            'AppNavigation["Settings"]="/catalog/dynamic/settings";'
            "})(AppNavigation||(AppNavigation={}));",
            'AppNavigation[dynamicRouteMember]="/catalog/dynamic/admin-v2";',
            '{const Pages={Query:"?tab=users",Fragment:"#security"};}',
            '{const PATHS={Logo:"/assets/logo.svg?v=1",App:"/assets/app.js#main"};}',
            '{const AppNavigation={Admin:"/catalog/negative/admin",Ready:"ready"};}',
            '{const Pages={Only:"/catalog/negative/single"};}',
        ]
    )
    route_negative_asset = _write_asset(root, "generated/route_negative.js", route_negative_lines)
    cases.append(
        _case(
            "route-category-negative",
            route_negative_asset,
            labels=[],
            forbidden=[
                {
                    "category": "endpoint",
                    "subtype": "client_route",
                    "value": "/catalog/dynamic/admin-v1",
                    "line": 501,
                },
                {
                    "category": "endpoint",
                    "subtype": "client_route",
                    "value": "/catalog/dynamic/settings",
                    "line": 501,
                },
                {
                    "category": "endpoint",
                    "subtype": "client_route",
                    "value": "/catalog/dynamic/admin-v2",
                    "line": 502,
                },
                {
                    "category": "endpoint",
                    "subtype": "client_route",
                    "value": "?tab=users",
                    "line": 503,
                },
                {
                    "category": "endpoint",
                    "subtype": "client_route",
                    "value": "#security",
                    "line": 503,
                },
                {
                    "category": "endpoint",
                    "subtype": "client_route",
                    "value": "/assets/logo.svg?v=1",
                    "line": 504,
                },
                {
                    "category": "endpoint",
                    "subtype": "client_route",
                    "value": "/assets/app.js#main",
                    "line": 504,
                },
                {
                    "category": "endpoint",
                    "subtype": "client_route",
                    "value": "/catalog/negative/admin",
                    "line": 505,
                },
                {
                    "category": "endpoint",
                    "subtype": "client_route",
                    "value": "/catalog/negative/single",
                    "line": 506,
                },
            ],
            evaluated_categories=["endpoint"],
            evaluated_subtypes={"endpoint": ["client_route"]},
            negative_opportunities={"endpoint/client_route": 509},
            tags=[
                "category-negative",
                "expected-incomplete",
                "finite-opportunities",
                "route-catalog-dynamic-mutation",
            ],
            must_not_be_partial=False,
        )
    )

    flow_lines: list[str] = []
    flow_labels: list[dict[str, object]] = []
    for index in range(125):
        flow_lines.append(
            f"function render{index:03d}(){{const value{index:03d}=location.hash;target.innerHTML=value{index:03d};}}"
        )
        flow_labels.append(
            {
                "category": "sink",
                "subtype": "taint_flow",
                "value": "URL/location -> innerhtml=",
                "line": index + 1,
                "expected_state": "confirmed",
            }
        )
        flow_labels.append(
            {
                "category": "sink",
                "subtype": "dom_html_sink",
                "value": "innerHTML=",
                "line": index + 1,
            }
        )
    flow_asset = _write_asset(root, "generated/flow_confirmed_positive.js", flow_lines)
    cases.append(
        _case(
            "flow-confirmed-positive",
            flow_asset,
            labels=flow_labels,
            evaluated_categories=["sink"],
            evaluated_subtypes={"sink": ["taint_flow", "dom_html_sink"]},
            tags=["confirmed-flow", "straight-line"],
        )
    )

    probable_flow_lines: list[str] = []
    probable_flow_labels: list[dict[str, object]] = []
    for index in range(125):
        probable_flow_lines.append(
            f"function renderMaybe{index:03d}(n){{let value{index:03d};for(let i=0;i<n;i++)"
            f"{{value{index:03d}=location.hash;}}target.innerHTML=value{index:03d};}}"
        )
        probable_flow_labels.append(
            {
                "category": "sink",
                "subtype": "taint_flow",
                "value": "URL/location -> innerhtml=",
                "line": index + 1,
                "expected_state": "probable",
            }
        )
        probable_flow_labels.append(
            {
                "category": "sink",
                "subtype": "dom_html_sink",
                "value": "innerHTML=",
                "line": index + 1,
            }
        )
    probable_flow_asset = _write_asset(
        root, "generated/flow_probable_positive.js", probable_flow_lines
    )
    cases.append(
        _case(
            "flow-probable-positive",
            probable_flow_asset,
            labels=probable_flow_labels,
            evaluated_categories=["sink"],
            evaluated_subtypes={"sink": ["taint_flow", "dom_html_sink"]},
            tags=["probable-flow", "loop-may-not-execute"],
        )
    )

    flow_negative_lines = [
        f'function renderSafe{index:03d}(){{const value{index:03d}="safe";target.innerHTML=value{index:03d};}}'
        for index in range(500)
    ]
    flow_negative_asset = _write_asset(root, "generated/flow_negative.js", flow_negative_lines)
    flow_negative_labels = [
        {
            "category": "sink",
            "subtype": "dom_html_sink",
            "value": "innerHTML=",
            "line": index + 1,
        }
        for index in range(500)
    ]
    cases.append(
        _case(
            "flow-category-negative",
            flow_negative_asset,
            labels=flow_negative_labels,
            evaluated_categories=["sink"],
            evaluated_subtypes={"sink": ["taint_flow", "dom_html_sink"]},
            negative_opportunities={
                "sink/taint_flow": 500,
                "sink/taint_flow@confirmed": 500,
                "sink/taint_flow@probable": 500,
            },
            tags=["category-negative", "finite-opportunities"],
        )
    )

    unreachable_shapes = {
        "return": "function unreachableReturn(){const x=location.hash;return;target.innerHTML=x;}",
        "false-branch": "if(false){target.innerHTML=location.hash;}",
        "short-circuit": "true || (target.innerHTML=location.hash);",
        "switch-break": "switch(1){case 1:break;target.innerHTML=location.hash;}",
    }
    for name, source in unreachable_shapes.items():
        asset = _write_asset(root, f"generated/flow_unreachable_{name}.js", [source])
        cases.append(
            _case(
                f"flow-unreachable-{name}",
                asset,
                labels=[
                    {
                        "category": "sink",
                        "subtype": "dom_html_sink",
                        "value": "innerHTML=",
                        "line": 1,
                    }
                ],
                forbidden=[
                    {
                        "category": "sink",
                        "subtype": "taint_flow",
                        "value": "URL/location -> innerhtml=",
                        "metadata": {"confirmed": True},
                    }
                ],
                evaluated_categories=["sink"],
                evaluated_subtypes={"sink": ["taint_flow", "dom_html_sink"]},
                negative_opportunities={
                    "sink/taint_flow@confirmed": 1,
                    "sink/taint_flow@probable": 1,
                },
                tags=["hard-zero", "unreachable-confirmed"],
            )
        )

    sink_negative_lines = [
        f'target.textContent="safe sink control {index:03d}";' for index in range(500)
    ]
    sink_negative_asset = _write_asset(
        root,
        "generated/sink_negative.js",
        sink_negative_lines,
    )
    cases.append(
        _case(
            "dom-sink-category-negative",
            sink_negative_asset,
            labels=[],
            evaluated_categories=["sink"],
            evaluated_subtypes={"sink": ["dom_html_sink"]},
            negative_opportunities={
                "sink": 500,
                "sink/dom_html_sink": 500,
            },
            tags=["category-negative", "safe-text-sink", "finite-opportunities"],
        )
    )

    # Independently templated detector-family cases prevent a single large generated file from
    # satisfying both Wilson sample counts and case-diversity release gates.
    aws_variant_lines = [
        f'const syntheticAwsVariant{index:03d}="ABIA{index:016d}";' for index in range(25)
    ]
    aws_variant_labels = [
        {
            "category": "secret",
            "subtype": "aws_access_key",
            "value": f"ABIA{index:016d}",
            "line": index + 1,
        }
        for index in range(25)
    ]
    cases.append(
        _case(
            "secret-known-provider-prefix-variant",
            _write_asset(root, "manual/secret_known_prefix_variant.js", aws_variant_lines),
            labels=aws_variant_labels,
            evaluated_categories=["secret"],
            evaluated_subtypes={"secret": ["aws_access_key"]},
            tags=[
                "manual-adjudication",
                "provider-prefix-variant",
                "synthetic-invalid-credentials",
            ],
        )
    )
    secret_manual_negative_lines = [
        f'const placeholder{index:03d}="replace-with-secret-{index:03d}";' for index in range(100)
    ]
    cases.append(
        _case(
            "secret-manual-negative",
            _write_asset(
                root, "manual/secret_negative_placeholders.js", secret_manual_negative_lines
            ),
            labels=[],
            evaluated_categories=["secret"],
            evaluated_subtypes={"secret": ["aws_access_key", "potential_secret"]},
            negative_opportunities={
                "secret": 100,
                "secret/aws_access_key": 100,
                "secret/potential_secret": 100,
            },
            tags=["manual-adjudication", "placeholder-negative", "finite-opportunities"],
        )
    )

    domain_link_lines = [
        f'const linkLocal{index:03d}="http://169.254.{index + 1}.{index + 10}/health";'
        for index in range(25)
    ]
    domain_link_labels = [
        {
            "category": "domain",
            "subtype": "link_local_ip",
            "value": f"169.254.{index + 1}.{index + 10}",
            "line": index + 1,
        }
        for index in range(25)
    ]
    cases.append(
        _case(
            "domain-link-local-positive",
            _write_asset(root, "manual/domain_link_local_positive.js", domain_link_lines),
            labels=domain_link_labels,
            evaluated_categories=["domain"],
            evaluated_subtypes={"domain": ["link_local_ip"]},
            tags=["manual-adjudication", "link-local", "ssrf-surface"],
        )
    )
    domain_internal_lines = [
        f'const internalService{index:03d}="https://service-{index:03d}.corp.internal/api";'
        for index in range(25)
    ]
    domain_internal_labels = [
        {
            "category": "domain",
            "subtype": "internal_domain",
            "value": f"service-{index:03d}.corp.internal",
            "line": index + 1,
        }
        for index in range(25)
    ]
    cases.append(
        _case(
            "domain-internal-positive",
            _write_asset(root, "manual/domain_internal_positive.js", domain_internal_lines),
            labels=domain_internal_labels,
            evaluated_categories=["domain"],
            evaluated_subtypes={"domain": ["internal_domain"]},
            tags=["manual-adjudication", "internal-host", "url-context"],
        )
    )
    for suffix, lines in (
        (
            "public-range",
            [
                f'const publicRange{index:03d}="172.32.{index // 250}.{index % 250 + 1}";'
                for index in range(250)
            ],
        ),
        (
            "invalid-range",
            [f'const invalidRange{index:03d}="999.999.{index:03d}.999";' for index in range(250)],
        ),
    ):
        cases.append(
            _case(
                f"domain-{suffix}-negative",
                _write_asset(root, f"manual/domain_negative_{suffix}.js", lines),
                labels=[],
                evaluated_categories=["domain"],
                negative_opportunities={"domain": 250},
                tags=["manual-adjudication", "ip-boundary-negative", "finite-opportunities"],
            )
        )

    flag_literal_lines = [
        f'const flagKey{index:03d}="feature_flag_checkout_{index:03d}";' for index in range(25)
    ]
    flag_literal_labels = [
        {
            "category": "flag",
            "subtype": "feature_flag",
            "value": f"feature_flag_checkout_{index:03d}",
            "line": index + 1,
        }
        for index in range(25)
    ]
    flag_literal_forbidden = [
        {
            "category": "secret",
            "subtype": "potential_secret",
            "value": f"feature_flag_checkout_{index:03d}",
            "line": index + 1,
        }
        for index in range(25)
    ]
    cases.append(
        _case(
            "flag-literal-positive",
            _write_asset(root, "manual/flag_literal_positive.js", flag_literal_lines),
            labels=flag_literal_labels,
            forbidden=flag_literal_forbidden,
            evaluated_categories=["flag", "secret"],
            evaluated_subtypes={
                "flag": ["feature_flag"],
                "secret": ["potential_secret"],
            },
            negative_opportunities={
                "secret": 25,
                "secret/potential_secret": 25,
            },
            tags=[
                "confirmed-secret-fp",
                "hard-zero",
                "literal-key",
                "manual-adjudication",
                "word-boundary",
            ],
        )
    )
    flag_sdk_lines = [
        'import * as LDClient from "launchdarkly-js-client-sdk";',
        'const client = LDClient.initialize("synthetic-fixture");',
    ]
    flag_sdk_labels: list[dict[str, object]] = []
    for index in range(25):
        value = f"checkout-redesign-{index:03d}"
        flag_sdk_lines.append(f'client.variation("{value}", false);')
        flag_sdk_labels.append(
            {
                "category": "flag",
                "subtype": "flag_sdk",
                "value": value,
                "line": len(flag_sdk_lines),
            }
        )
    launchdarkly_entropy_key = "QWxwaGE5eFZhcmlhbnQ3S2V5MjlQ"
    flag_sdk_lines.append(f'client.variation("{launchdarkly_entropy_key}",false);')
    launchdarkly_entropy_line = len(flag_sdk_lines)
    flag_sdk_labels.append(
        {
            "category": "flag",
            "subtype": "flag_sdk",
            "value": launchdarkly_entropy_key,
            "line": launchdarkly_entropy_line,
        }
    )
    flag_sdk_forbidden = [
        {
            "category": "secret",
            "subtype": "potential_secret",
            "value": launchdarkly_entropy_key,
            "line": launchdarkly_entropy_line,
        }
    ]
    cases.append(
        _case(
            "flag-sdk-positive",
            _write_asset(root, "manual/flag_sdk_positive.js", flag_sdk_lines),
            labels=flag_sdk_labels,
            forbidden=flag_sdk_forbidden,
            evaluated_categories=["flag", "secret"],
            evaluated_subtypes={
                "flag": ["flag_sdk"],
                "secret": ["potential_secret"],
            },
            negative_opportunities={
                "secret": len(flag_sdk_forbidden),
                "secret/potential_secret": len(flag_sdk_forbidden),
            },
            tags=[
                "hard-zero",
                "launchdarkly",
                "manual-adjudication",
                "sdk-provenance",
            ],
        )
    )
    for suffix, lines in (
        (
            "prose",
            [
                f'const message{index:03d}="Run experiment {index:03d} and toggle it";'
                for index in range(250)
            ],
        ),
        (
            "generic-method",
            [f'calculator{index:03d}.variation("display-{index:03d}");' for index in range(250)],
        ),
    ):
        labels: list[dict[str, object]] = []
        forbidden: list[dict[str, object]] = []
        evaluated_categories = ["flag"]
        evaluated_subtypes: dict[str, list[str]] = {}
        negative_opportunities = {"flag": 250}
        tags = ["manual-adjudication", "provenance-negative", "finite-opportunities"]
        if suffix == "prose":
            lines.extend(
                [
                    'import {SplitFactory} from "@splitsoftware/splitio";',
                    "const splitClient=SplitFactory().client();",
                    'splitClient.getTreatment("U3BsaXQ5eFZhcmlhbnQ3S2V5MzFQ");',
                ]
            )
            split_line = len(lines)
            labels.append(
                {
                    "category": "flag",
                    "subtype": "flag_sdk",
                    "value": "U3BsaXQ5eFZhcmlhbnQ3S2V5MzFQ",
                    "line": split_line,
                }
            )
            forbidden.append(
                {
                    "category": "secret",
                    "subtype": "potential_secret",
                    "value": "U3BsaXQ5eFZhcmlhbnQ3S2V5MzFQ",
                    "line": split_line,
                }
            )
            evaluated_categories.append("secret")
            evaluated_subtypes = {
                "flag": ["flag_sdk"],
                "secret": ["potential_secret"],
            }
            negative_opportunities.update(
                {
                    "secret": 1,
                    "secret/potential_secret": 1,
                }
            )
            tags.extend(["hard-zero", "sdk-provenance", "splitio"])
        cases.append(
            _case(
                f"flag-{suffix}-negative",
                _write_asset(root, f"manual/flag_negative_{suffix}.js", lines),
                labels=labels,
                forbidden=forbidden,
                evaluated_categories=evaluated_categories,
                evaluated_subtypes=evaluated_subtypes,
                negative_opportunities=negative_opportunities,
                tags=tags,
            )
        )

    debugger_lines = [f"function inspect{index:03d}(){{debugger;}}" for index in range(25)]
    debugger_labels = [
        {
            "category": "debug",
            "subtype": "debugger_statement",
            "value": "debugger",
            "line": index + 1,
        }
        for index in range(25)
    ]
    cases.append(
        _case(
            "debugger-statement-positive",
            _write_asset(root, "manual/debugger_statement_positive.js", debugger_lines),
            labels=debugger_labels,
            evaluated_categories=["debug"],
            evaluated_subtypes={"debug": ["debugger_statement"]},
            tags=["manual-adjudication", "ast-statement", "comment-exclusion"],
        )
    )
    source_map_lines = [f"//# sourceMappingURL=debug-{index:03d}.js.map" for index in range(25)]
    source_map_labels = [
        {
            "category": "debug",
            "subtype": "source_map_reference",
            "value": f"debug-{index:03d}.js.map",
            "line": index + 1,
        }
        for index in range(25)
    ]
    cases.append(
        _case(
            "debug-source-map-positive",
            _write_asset(root, "manual/debug_source_map_positive.js", source_map_lines),
            labels=source_map_labels,
            evaluated_categories=["debug"],
            evaluated_subtypes={"debug": ["source_map_reference"]},
            tags=["manual-adjudication", "line-directive", "source-disclosure"],
        )
    )
    for suffix, lines in (
        (
            "string",
            [
                f'const debugText{index:03d}="debugger sourceMappingURL {index:03d}";'
                for index in range(250)
            ],
        ),
        (
            "comment",
            [f"// debugger sourceMappingURL mention {index:03d}" for index in range(250)],
        ),
    ):
        cases.append(
            _case(
                f"debug-{suffix}-negative",
                _write_asset(root, f"manual/debug_negative_{suffix}.js", lines),
                labels=[],
                evaluated_categories=["debug"],
                negative_opportunities={"debug": 250},
                tags=["manual-adjudication", "lexical-context-negative", "finite-opportunities"],
            )
        )

    upload_form_lines = [
        f'const form{index:03d}=new FormData(); form{index:03d}.append("file",file{index:03d});'
        for index in range(25)
    ]
    upload_form_labels = [
        {
            "category": "upload",
            "subtype": "file_upload",
            "value": "new FormData()",
            "line": index + 1,
        }
        for index in range(25)
    ]
    cases.append(
        _case(
            "upload-formdata-positive",
            _write_asset(root, "manual/upload_formdata_positive.js", upload_form_lines),
            labels=upload_form_labels,
            evaluated_categories=["upload"],
            evaluated_subtypes={"upload": ["file_upload"]},
            tags=["manual-adjudication", "formdata", "file-object"],
        )
    )
    upload_validation_lines = [
        f'const uploadOptions{index:03d}={{allowedExt:["jpg","png"],maxSize:{index + 1}000}};'
        for index in range(25)
    ]
    upload_validation_labels = [
        {
            "category": "upload",
            "subtype": "client_side_file_validation",
            "value": "allowedExt",
            "line": index + 1,
        }
        for index in range(25)
    ]
    cases.append(
        _case(
            "upload-client-validation-positive",
            _write_asset(root, "manual/upload_validation_positive.js", upload_validation_lines),
            labels=upload_validation_labels,
            evaluated_categories=["upload"],
            evaluated_subtypes={"upload": ["client_side_file_validation"]},
            tags=["manual-adjudication", "extension-allowlist", "client-only-validation"],
        )
    )
    for suffix, lines in (
        (
            "format-enum",
            [f'const formats{index:03d}=["json","xml","yaml","toml"];' for index in range(250)],
        ),
        (
            "profile-types",
            [f'const profileTypes{index:03d}=["zip","home","work"];' for index in range(250)],
        ),
    ):
        cases.append(
            _case(
                f"upload-{suffix}-negative",
                _write_asset(root, f"manual/upload_negative_{suffix}.js", lines),
                labels=[],
                evaluated_categories=["upload"],
                negative_opportunities={"upload": 250},
                tags=["manual-adjudication", "enum-negative", "finite-opportunities"],
            )
        )

    for variant, quote in (("double", '"'), ("single", "'")):
        chunk_lines = [
            f"import(/* webpackChunkName: {quote}admin-{index:03d}{quote} */ "
            f"{quote}./AdminPage{index:03d}{quote});"
            for index in range(25)
        ]
        chunk_labels = [
            {
                "category": "endpoint",
                "subtype": "webpack_named_chunk",
                "value": f"admin-{index:03d} -> ./AdminPage{index:03d}",
                "line": index + 1,
            }
            for index in range(25)
        ]
        cases.append(
            _case(
                f"chunk-webpack-{variant}-positive",
                _write_asset(root, f"manual/chunk_webpack_{variant}_positive.js", chunk_lines),
                labels=chunk_labels,
                evaluated_categories=["endpoint"],
                evaluated_subtypes={"endpoint": ["webpack_named_chunk"]},
                tags=["manual-adjudication", "webpack-magic-comment", f"{variant}-quote"],
            )
        )
    chunk_negative_cases = {
        "comment": [
            f'// import(/* webpackChunkName: "hidden-{index:03d}" */ "./Hidden");'
            for index in range(250)
        ],
        "file-path": [
            f'const file{index:03d}={{path:"src/page-{index:03d}.js"}};' for index in range(250)
        ],
    }
    for suffix, lines in chunk_negative_cases.items():
        cases.append(
            _case(
                f"chunk-{suffix}-negative",
                _write_asset(root, f"manual/chunk_negative_{suffix}.js", lines),
                labels=[],
                evaluated_categories=["endpoint"],
                evaluated_subtypes={"endpoint": ["client_route", "webpack_named_chunk"]},
                negative_opportunities={
                    "endpoint": 250,
                    "endpoint/webpack_named_chunk": 250,
                    "endpoint/client_route": 250,
                },
                tags=["manual-adjudication", "chunk-context-negative", "finite-opportunities"],
            )
        )

    modern_route_lines = [
        f'const router{index:03d}=createBrowserRouter([{{path:"/modern/routes/{index:03d}",element:Page{index:03d}}}]);'
        for index in range(25)
    ]
    modern_route_labels = [
        {
            "category": "endpoint",
            "subtype": "client_route",
            "value": f"/modern/routes/{index:03d}",
            "line": index + 1,
        }
        for index in range(25)
    ]
    modern_route_forbidden: list[dict[str, object]] = []
    modern_route_flag_forbidden: list[dict[str, object]] = []
    modern_route_lines.append(
        "var Pages;(function(Pages){"
        'Pages["Admin"]="/catalog/compiled/admin-v1";'
        'Pages["Settings"]="/catalog/compiled/settings";'
        'Pages["Audit"]="/catalog/compiled/audit?tab=users";'
        'Pages["Profile"]="/catalog/compiled/profile#security";'
        'Pages["Admin"]="/catalog/compiled/admin-v2";'
        "})(Pages||(Pages={}));"
    )
    compiled_line = len(modern_route_lines)
    modern_route_lines.append('Pages["Admin"]="/catalog/compiled/admin-v3";')
    compiled_final_line = len(modern_route_lines)
    modern_route_labels.extend(
        [
            {
                "category": "endpoint",
                "subtype": "client_route",
                "value": "/catalog/compiled/admin-v3",
                "line": compiled_final_line,
            },
            {
                "category": "endpoint",
                "subtype": "client_route",
                "value": "/catalog/compiled/settings",
                "line": compiled_line,
            },
            {
                "category": "endpoint",
                "subtype": "client_route",
                "value": "/catalog/compiled/audit?tab=users",
                "line": compiled_line,
            },
            {
                "category": "endpoint",
                "subtype": "client_route",
                "value": "/catalog/compiled/profile#security",
                "line": compiled_line,
            },
        ]
    )
    modern_route_forbidden.extend(
        [
            {
                "category": "endpoint",
                "subtype": "client_route",
                "value": "/catalog/compiled/admin-v1",
                "line": compiled_line,
            },
            {
                "category": "endpoint",
                "subtype": "client_route",
                "value": "/catalog/compiled/admin-v2",
                "line": compiled_line,
            },
        ]
    )
    for value, line in (
        ("/catalog/compiled/settings", compiled_line),
        ("/catalog/compiled/audit?tab=users", compiled_line),
        ("/catalog/compiled/profile#security", compiled_line),
    ):
        modern_route_flag_forbidden.append(
            {
                "category": "flag",
                "subtype": "config_endpoint",
                "value": value,
                "line": line,
            }
        )
    modern_route_lines.append(
        'let corpusRoutePrefix="/catalog/snapshot/v1";'
        'corpusRoutePrefix="/catalog/snapshot/v2";'
        'const CORPUS_ROUTES=[corpusRoutePrefix+"/admin",corpusRoutePrefix+"/settings"];'
    )
    snapshot_line = len(modern_route_lines)
    modern_route_labels.extend(
        [
            {
                "category": "endpoint",
                "subtype": "client_route",
                "value": "/catalog/snapshot/v2/admin",
                "line": snapshot_line,
            },
            {
                "category": "endpoint",
                "subtype": "client_route",
                "value": "/catalog/snapshot/v2/settings",
                "line": snapshot_line,
            },
        ]
    )
    modern_route_forbidden.extend(
        [
            {
                "category": "endpoint",
                "subtype": "client_route",
                "value": "/catalog/snapshot/v1/admin",
                "line": snapshot_line,
            },
            {
                "category": "endpoint",
                "subtype": "client_route",
                "value": "/catalog/snapshot/v1/settings",
                "line": snapshot_line,
            },
        ]
    )
    modern_route_flag_forbidden.append(
        {
            "category": "flag",
            "subtype": "config_endpoint",
            "value": "/catalog/snapshot/v2/settings",
            "line": snapshot_line,
        }
    )
    modern_route_flag_forbidden.append(
        {
            "category": "flag",
            "subtype": "config_endpoint",
            "value": "/settings",
            "line": snapshot_line,
        }
    )
    # F-10 (F10-d): request URLs composed of values the same file writes to globals, of replaced
    # values, numbers and sums; then the same shapes with a value the file does not tell, where the
    # request stays and nothing is filled in. Writing globals costs coverage of the proven lane, so
    # they extend this case, which is a reviewed partial one already.
    def composed_row(line: str, *labels: tuple[str, str, str]) -> None:
        modern_route_lines.append(line)
        for subtype, value, method in labels:
            label: dict[str, object] = {"category": "endpoint", "subtype": subtype, "value": value}
            if method:
                label["method"] = method
            modern_route_labels.append({**label, "line": len(modern_route_lines)})

    for index in range(5):
        number = f"{index:03d}"
        host = f"https://api-{number}.example.com"
        composed_row(
            f'window.BASE_{number}="{host}";fetch(window.BASE_{number}+"/v1/orders/{number}",'
            '{method:"PUT"});',
            ("api_endpoint", f"{host}/v1/orders/{number}", "PUT"), ("full_url", host, ""),
        )
        composed_row(
            f'function user{number}(id){{return fetch(window.BASE_{number}+"/v1/users/"+id)}}',
            ("api_endpoint", f"{host}/v1/users/${{id}}", "GET"),
        )
        composed_row(
            f'var path{number}="/api/old/{number}";path{number}="/api/current/{number}";'
            f'fetch(path{number});',
            ("api_endpoint", f"/api/current/{number}", "GET"), ("api_path", f"/api/old/{number}", ""),
        )
        composed_row(
            f'function page{number}(p){{return fetch("/api/pages/{number}?size="+20+"&page="+(p+1),'
            '{method:"DELETE"})}',
            ("api_endpoint", f"/api/pages/{number}?size=20&page=${{...}}", "DELETE"),
        )
    for index in range(5):
        number = f"{index:03d}"
        first, second = f"https://a-{number}.example.com", f"https://b-{number}.example.com"
        for name, written in (
            ("COUNT", "17"),
            ("CALL", "readBase()"),
            ("TWO", f'pick()?"{first}":"{second}"'),
        ):
            path = f"/v1/{name.lower()}/{number}"
            composed_row(
                f'window.{name}_{number}={written};fetch(window.{name}_{number}+"{path}");',
                ("api_endpoint", "${...}" + path, "GET"),
            )
            modern_route_forbidden.append({
                "category": "endpoint", "subtype": "api_endpoint", "value": path,
                "line": len(modern_route_lines),
            })
        composed_row(
            f'window.HERE_{number}=location.origin;fetch(window.HERE_{number}+"/v1/here/{number}");',
            ("api_endpoint", f"${{location.origin}}/v1/here/{number}", "GET"),
        )
    cases.append(
        _case(
            "route-browser-router-positive",
            _write_asset(root, "manual/route_browser_router_positive.js", modern_route_lines),
            labels=modern_route_labels,
            forbidden=[
                *modern_route_forbidden,
                *modern_route_flag_forbidden,
            ],
            evaluated_categories=["endpoint", "flag"],
            evaluated_subtypes={
                "endpoint": ["api_endpoint", "api_path", "client_route", "full_url"],
                "flag": ["config_endpoint"],
            },
            negative_opportunities={
                "endpoint": len(modern_route_forbidden),
                **{
                    f"endpoint/{subtype}": sum(item["subtype"] == subtype for item in modern_route_forbidden)
                    for subtype in ("api_endpoint", "client_route")
                },
                "flag": len(modern_route_flag_forbidden),
                "flag/config_endpoint": len(modern_route_flag_forbidden),
            },
            tags=[
                "final-state",
                "global-composed",
                "manual-adjudication",
                "react-router",
                "structural-route",
                "transpiled-enum",
            ],
        )
    )

    tsx_source = (
        "const corpusFetch=fetch,corpusStringify=JSON.stringify;"
        "const input: string = location.hash; const view=<div dangerouslySetInnerHTML={{__html: input}}/>; "
        'corpusFetch("/api/tsx-modern?page=1",{method:"POST",headers:{Authorization:"Bearer synthetic",'
        '"X-Mode":"tsx"},body:corpusStringify({name:"value"})});'
    )
    tsx_lines = [
        tsx_source,
        'enum Pages { Admin="/catalog/pages/admin", Settings="/catalog/pages/settings", '
        'Audit="/catalog/pages/audit?tab=users", '
        'Login="/catalog/pages/login?redirect=https://example.test/after" }',
        'export enum PATHS { Audit="/catalog/paths/audit", Billing="/catalog/paths/billing", '
        'Profile="/catalog/paths/profile#security" }',
    ]
    cases.append(
        _case(
            "modern-tsx-multidetector-positive",
            _write_asset(root, "manual/modern_security.tsx", tsx_lines),
            labels=[
                {
                    "category": "endpoint",
                    "subtype": "api_endpoint",
                    "value": "/api/tsx-modern?page=1",
                    "method": "POST",
                    "line": 1,
                    "contract": {
                        "method": "POST",
                        "headers": {"X-Mode": "tsx"},
                        "auth": {"scheme": "bearer", "in": "header"},
                        "query_params": {"page": "1"},
                        "body": {"kind": "json", "shape": {"name": "string"}},
                    },
                },
                {
                    "category": "sink",
                    "subtype": "dom_html_sink",
                    "value": "innerHTML=",
                    "line": 1,
                },
                {
                    "category": "sink",
                    "subtype": "taint_flow",
                    "value": "URL/location -> innerhtml=",
                    "line": 1,
                    "expected_state": "confirmed",
                },
                {
                    "category": "endpoint",
                    "subtype": "client_route",
                    "value": "/catalog/pages/admin",
                    "line": 2,
                },
                {
                    "category": "endpoint",
                    "subtype": "client_route",
                    "value": "/catalog/pages/settings",
                    "line": 2,
                },
                {
                    "category": "endpoint",
                    "subtype": "client_route",
                    "value": "/catalog/pages/audit?tab=users",
                    "line": 2,
                },
                {
                    "category": "endpoint",
                    "subtype": "client_route",
                    "value": "/catalog/pages/login?redirect=https://example.test/after",
                    "line": 2,
                },
                {
                    "category": "endpoint",
                    "subtype": "client_route",
                    "value": "/catalog/paths/audit",
                    "line": 3,
                },
                {
                    "category": "endpoint",
                    "subtype": "client_route",
                    "value": "/catalog/paths/billing",
                    "line": 3,
                },
                {
                    "category": "endpoint",
                    "subtype": "client_route",
                    "value": "/catalog/paths/profile#security",
                    "line": 3,
                },
            ],
            evaluated_categories=["endpoint", "sink"],
            evaluated_subtypes={
                "endpoint": ["api_endpoint", "client_route"],
                "sink": ["dom_html_sink", "taint_flow"],
            },
            language="tsx",
            graph={
                "must_not_truncate": True,
                "required_edge_types": ["same_file"],
                "min_edges": 1,
                "permutation_invariant": True,
            },
            tags=[
                "confirmed-flow",
                "manual-adjudication",
                "request-contract",
                "tsx",
                "typescript-enum",
            ],
        )
    )

    minified_source = (
        'const corpusFetch=fetch,corpusStringify=JSON.stringify;'
        'import * as configcat from "configcat-js";'
        'const configCatClient=configcat.getClient("synthetic-sdk-key");'
        'configCatClient.getValue("Q29uZmlnQ2F0OVZhcmlhbnQ3S2V5",false);'
        'const k="feature_flag_minified_checkout";corpusFetch("/api/minified");'
        "function r(){const x=location.hash;target.innerHTML=x}"
    )
    cases.append(
        _case(
            "minified-multidetector-positive",
            _write_asset(root, "manual/minified_security.js", [minified_source]),
            labels=[
                {
                    "category": "endpoint",
                    "subtype": "api_endpoint",
                    "value": "/api/minified",
                    "method": "GET",
                    "line": 1,
                },
                {
                    "category": "flag",
                    "subtype": "feature_flag",
                    "value": "feature_flag_minified_checkout",
                    "line": 1,
                },
                {
                    "category": "flag",
                    "subtype": "flag_sdk",
                    "value": "Q29uZmlnQ2F0OVZhcmlhbnQ3S2V5",
                    "line": 1,
                },
                {
                    "category": "sink",
                    "subtype": "dom_html_sink",
                    "value": "innerHTML=",
                    "line": 1,
                },
                {
                    "category": "sink",
                    "subtype": "taint_flow",
                    "value": "URL/location -> innerhtml=",
                    "line": 1,
                    "expected_state": "confirmed",
                },
            ],
            forbidden=[
                {
                    "category": "flag",
                    "subtype": "flag_sdk",
                    "value": "synthetic-sdk-key",
                    "line": 1,
                },
                {
                    "category": "secret",
                    "subtype": "potential_secret",
                    "value": "feature_flag_minified_checkout",
                    "line": 1,
                },
                {
                    "category": "secret",
                    "subtype": "potential_secret",
                    "value": "Q29uZmlnQ2F0OVZhcmlhbnQ3S2V5",
                    "line": 1,
                },
            ],
            evaluated_categories=["endpoint", "secret", "flag", "sink"],
            evaluated_subtypes={
                "endpoint": ["api_endpoint"],
                "secret": ["potential_secret"],
                "flag": ["feature_flag", "flag_sdk"],
                "sink": ["dom_html_sink", "taint_flow"],
            },
            negative_opportunities={
                "flag": 1,
                "flag/flag_sdk": 1,
                "secret": 2,
                "secret/potential_secret": 2,
            },
            language="minified",
            tags=[
                "confirmed-flow",
                "confirmed-secret-fp",
                "configcat",
                "hard-zero",
                "manual-adjudication",
                "minified",
                "multi-detector",
                "sdk-provenance",
            ],
        )
    )

    probable_variant = (
        "function renderConditional(ok){let value;if(ok){value=location.search;}"
        "target.innerHTML=value;}"
    )
    cases.append(
        _case(
            "flow-probable-conditional-positive",
            _write_asset(root, "manual/flow_probable_conditional.js", [probable_variant]),
            labels=[
                {
                    "category": "sink",
                    "subtype": "dom_html_sink",
                    "value": "innerHTML=",
                    "line": 1,
                },
                {
                    "category": "sink",
                    "subtype": "taint_flow",
                    "value": "URL/location -> innerhtml=",
                    "line": 1,
                    "expected_state": "probable",
                },
            ],
            evaluated_categories=["sink"],
            evaluated_subtypes={"sink": ["dom_html_sink", "taint_flow"]},
            tags=["manual-adjudication", "probable-flow", "conditional-definition"],
        )
    )
    safe_sink_variant_lines = [
        f'target.setAttribute("aria-label","safe-{index:03d}");' for index in range(100)
    ]
    cases.append(
        _case(
            "dom-sink-safe-attribute-negative",
            _write_asset(root, "manual/sink_negative_safe_attribute.js", safe_sink_variant_lines),
            labels=[],
            evaluated_categories=["sink"],
            evaluated_subtypes={"sink": ["dom_html_sink"]},
            negative_opportunities={"sink": 100, "sink/dom_html_sink": 100},
            tags=["manual-adjudication", "safe-attribute", "finite-opportunities"],
        )
    )

    config_subtypes = [
        "auth0_domain",
        "firebase_database_url",
        "firebase_storage_url",
        "google_oauth_client",
        "google_service_account",
        "newrelic_browser_key",
        "sentry_dsn",
        "ssh_public_key",
        "stripe_publishable_key",
        "twilio_account_sid",
        "twilio_api_key_sid",
    ]
    config_negative_opportunities = {
        "config": 250,
        **{f"config/{subtype}": 250 for subtype in config_subtypes},
    }
    ssh_ed25519 = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBkZGRkZGRkZGRkZGRkZGRkZGRkZGRkZGRkZGRkZGRkZ"
    ssh_ecdsa = (
        "ecdsa-sha2-nistp256 "
        "AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBCMjIyMjIyMjIyMjIyMj"
        "IyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyM="
    )
    stripe_config_lines: list[str] = []
    stripe_config_labels: list[dict[str, object]] = []
    auth0_localities = ("eu", "eu-2", "us-3", "au", "jp")
    for index in range(25):
        google_oauth = f"{1234567890 + index}-corpus{index:02d}mobile.apps.googleusercontent.com"
        stripe_public = f"pk_test_{index:024d}"
        twilio_key = f"SK{index + 1:032x}"
        twilio_account = f"AC{(1 << 127) + index:032x}"
        firebase_database = (
            f"matrix-{index}.firebaseio.com"
            if index % 2 == 0
            else f"matrix-{index}.europe-west1.firebasedatabase.app"
        )
        firebase_storage = f"matrix-{index}.firebasestorage.app"
        newrelic = f"NRJS-{index + 1:019x}"
        sentry = f"https://{index + 1:032x}@o{321 + index}.ingest.de.sentry.io/{654 + index}"
        auth0 = f"tenant-{index}.{auth0_localities[index % len(auth0_localities)]}.auth0.com"
        rows = (
            (
                f'const oauthClient{index:03d}="{google_oauth}";',
                "google_oauth_client",
                google_oauth,
            ),
            (
                f'const stripePublic{index:03d}="{stripe_public}";',
                "stripe_publishable_key",
                stripe_public,
            ),
            (f'const twilioKey{index:03d}="{twilio_key}";', "twilio_api_key_sid", twilio_key),
            (
                f'const twilioAccount{index:03d}="{twilio_account}";',
                "twilio_account_sid",
                twilio_account,
            ),
            (
                f'const firebaseDb{index:03d}="{firebase_database}";',
                "firebase_database_url",
                firebase_database,
            ),
            (
                f'const firebaseStorage{index:03d}="{firebase_storage}";',
                "firebase_storage_url",
                firebase_storage,
            ),
            (f'const browserKey{index:03d}="{newrelic}";', "newrelic_browser_key", newrelic),
            (f'const sentryDsn{index:03d}="{sentry}";', "sentry_dsn", sentry),
            (f'const authDomain{index:03d}="{auth0}";', "auth0_domain", auth0),
            (f'const publicKey{index:03d}="{ssh_ed25519}";', "ssh_public_key", ssh_ed25519),
            (
                f'const serviceAccount{index:03d}={{type:"service_account",project_id:"matrix-{index}"}};',
                "google_service_account",
                "service_account",
            ),
        )
        for line, subtype, value in rows:
            stripe_config_lines.append(line)
            stripe_config_labels.append(
                {
                    "category": "config",
                    "subtype": subtype,
                    "value": value,
                    "line": len(stripe_config_lines),
                }
            )
    cases.append(
        _case(
            "config-stripe-publishable-positive",
            _write_asset(root, "manual/config_stripe_publishable_positive.js", stripe_config_lines),
            labels=stripe_config_labels,
            evaluated_categories=["config"],
            evaluated_subtypes={"config": config_subtypes},
            tags=["manual-adjudication", "public-identifier", "provider-matrix"],
        )
    )

    auth0_config_lines: list[str] = []
    auth0_config_labels: list[dict[str, object]] = []
    opaque_residual = "x9Qp7Lm2Vn8Kc4Rt6Yw3Za5Hs1Bd0EfG"
    separators = ((":", ""), ("[", "]"), ("=", ""))
    for index in range(25):
        auth0_value = f"composed-{index}.eu-2.auth0.com"
        database_value = f"composed-{index}.asia-southeast1.firebasedatabase.app"
        storage_value = f"composed-{index}.appspot.com"
        oauth_local = f"{7400000000000 + index}-composed{index:02d}client"
        stripe_public = f"pk_live_{index + 10:024d}"
        left, right = separators[index % len(separators)]
        composite = f"{stripe_public}{left}{opaque_residual}{right}"
        twilio_key = f"SK{(1 << 126) + index:032x}"
        twilio_account = f"AC{(1 << 125) + index:032x}"
        newrelic = f"NRJS-{(1 << 71) + index:019x}"
        sentry = (
            f"https://{(1 << 127) + index:032x}@o{800 + index}.ingest.us.sentry.io/{900 + index}"
        )
        rows = (
            (
                f'const authPart{index:03d}="composed-{index}";const authTenant{index:03d}=authPart{index:03d}+".eu-2.auth0.com";',
                ("config", "auth0_domain", auth0_value),
            ),
            (
                f'const dbPart{index:03d}="composed-{index}";const databaseURL{index:03d}=dbPart{index:03d}+".asia-southeast1.firebasedatabase.app";',
                ("config", "firebase_database_url", database_value),
            ),
            (
                f'const bucket{index:03d}="{storage_value}";const firebaseConfig{index:03d}={{storageBucket:bucket{index:03d}}};',
                ("config", "firebase_storage_url", storage_value),
            ),
            (
                f'const oauthPart{index:03d}="{oauth_local}";const oauthClient{index:03d}=oauthPart{index:03d}+".apps.googleusercontent.com";',
                ("config", "google_oauth_client", f"{oauth_local}.apps.googleusercontent.com"),
            ),
            (
                f'const publicResidual{index:03d}="{composite}";',
                ("config", "stripe_publishable_key", stripe_public),
            ),
            (
                f'const composedTwilioKey{index:03d}="{twilio_key}";',
                ("config", "twilio_api_key_sid", twilio_key),
            ),
            (
                f'const composedTwilioAccount{index:03d}="{twilio_account}";',
                ("config", "twilio_account_sid", twilio_account),
            ),
            (
                f'const composedBrowserKey{index:03d}="{newrelic}";',
                ("config", "newrelic_browser_key", newrelic),
            ),
            (
                f'const composedSentryDsn{index:03d}="{sentry}";',
                ("config", "sentry_dsn", sentry),
            ),
            (
                f'const composedPublicKey{index:03d}="{ssh_ecdsa}";',
                ("config", "ssh_public_key", ssh_ecdsa),
            ),
            (
                f'const composedServiceAccount{index:03d}={{"type":"service_account",project_id:"composed-{index}"}};',
                ("config", "google_service_account", "service_account"),
            ),
        )
        for line, (category, subtype, value) in rows:
            auth0_config_lines.append(line)
            auth0_config_labels.append(
                {
                    "category": category,
                    "subtype": subtype,
                    "value": value,
                    "line": len(auth0_config_lines),
                }
            )
            if line.startswith("const publicResidual"):
                auth0_config_labels.append(
                    {
                        "category": "secret",
                        "subtype": "potential_secret",
                        "value": opaque_residual,
                        "line": len(auth0_config_lines),
                    }
                )
    cases.append(
        _case(
            "config-auth0-domain-positive",
            _write_asset(root, "manual/config_auth0_domain_positive.js", auth0_config_lines),
            labels=auth0_config_labels,
            evaluated_categories=["config", "secret"],
            evaluated_subtypes={
                "config": config_subtypes,
                "secret": ["potential_secret"],
            },
            tags=["manual-adjudication", "static-provenance", "public-secret-residual"],
        )
    )

    config_secret_negative_lines = [
        f'const billingSecret{index:03d}="sk_test_{index:024d}";' for index in range(250)
    ]
    cases.append(
        _case(
            "config-private-credential-negative",
            _write_asset(
                root, "manual/config_negative_private_credentials.js", config_secret_negative_lines
            ),
            labels=[],
            evaluated_categories=["config"],
            negative_opportunities=config_negative_opportunities,
            evaluated_subtypes={"config": config_subtypes},
            tags=["manual-adjudication", "credential-not-public-config", "finite-opportunities"],
        )
    )

    config_lookalikes = (
        "evil.tenant-name.auth0.com",
        "tenant_bad.auth0.com",
        "tenant-name.us-9.auth0.com",
        "evil.demo-project.firebaseio.com",
        "demo-project.us-central1.firebasedatabase.app",
        "demo-project.firebasestorage.googleapis.com",
        "demo-project.appspot.com",
        "evil.1234567890-corp42mobile.apps.googleusercontent.com",
        "xpk_test_0123456789AbCdEfGhIjKlMn",
        "SK0123456789abcdef0123456789abcdeg",
        "ACfedcba9876543210fedcba98765432ZZ",
        "xNRJS-0123456789abcdef012",
        "https://0123456789abcdef0123456789abcdef@o321.ingest.de.sentry.io/654x",
        "ssh-rsa AAAAC3NzaC1lZDI1NTE5AAAAIBkZGRkZGRkZGRkZGRkZGRkZGRkZGRkZGRkZGRkZGRkZ",
        "service_account",
    )
    config_prose_negative_lines = [
        f'const providerNote{index:03d}="{config_lookalikes[index % len(config_lookalikes)]}";'
        for index in range(250)
    ]
    cases.append(
        _case(
            "config-provider-prose-negative",
            _write_asset(
                root, "manual/config_negative_provider_prose.js", config_prose_negative_lines
            ),
            labels=[],
            evaluated_categories=["config"],
            negative_opportunities=config_negative_opportunities,
            evaluated_subtypes={"config": config_subtypes},
            tags=["manual-adjudication", "provider-prose-negative", "finite-opportunities"],
        )
    )

    graphql_transport_lines: list[str] = []
    graphql_transport_labels: list[dict[str, object]] = []
    for index in range(25):
        client_operation = f"query ClientCorpus{index:03d}"
        transport_operation = f"query TransportCorpus{index:03d}"
        client_line = f'client.query({{query:"{client_operation} {{ viewer {{ id }} }}"}});'
        if index == 0:
            client_line = (
                'const {ApolloClient}=require("@apollo/client");'
                "const client=new ApolloClient({});" + client_line
            )
        graphql_transport_lines.extend(
            [
                client_line,
                (
                    f'fetch("/graphql/corpus/{index:03d}",{{method:"POST",body:JSON.stringify('
                    f'{{query:"{transport_operation} {{ node {{ id }} }}"}})}});'
                ),
            ]
        )
        graphql_transport_labels.extend(
            [
                {
                    "category": "endpoint",
                    "subtype": "graphql_operation",
                    "value": client_operation,
                    "line": index * 2 + 1,
                },
                {
                    "category": "endpoint",
                    "subtype": "api_endpoint",
                    "value": f"/graphql/corpus/{index:03d}",
                    "method": "POST",
                    "line": index * 2 + 2,
                },
                {
                    "category": "endpoint",
                    "subtype": "graphql_operation",
                    "value": transport_operation,
                    "line": index * 2 + 2,
                },
            ]
        )
    cases.append(
        _case(
            "graphql-transport-positive",
            _write_asset(root, "manual/graphql_transport_positive.js", graphql_transport_lines),
            labels=graphql_transport_labels,
            evaluated_categories=["endpoint"],
            evaluated_subtypes={"endpoint": ["api_endpoint", "graphql_operation"]},
            tags=["manual-adjudication", "graphql-client", "verified-transport"],
        )
    )

    graphql_document_lines = [
        f'const docs{index:03d}={{query:"query DocsCorpus{index:03d} {{ title }}"}};'
        for index in range(250)
    ]
    graphql_document_forbidden = [
        {
            "category": "endpoint",
            "subtype": "graphql_operation",
            "value": f"query DocsCorpus{index:03d}",
            "line": index + 1,
        }
        for index in range(250)
    ]
    # FIX-UD9 oracle extension (new subtype `graphql_document`): a plain `{query: ...}` object
    # is no tag call, tagged template or compiled document object, so it is no clue either.
    graphql_document_forbidden.extend(
        {
            "category": "endpoint",
            "subtype": "graphql_document",
            "value": f"query DocsCorpus{index:03d}",
            "line": index + 1,
        }
        for index in range(250)
    )
    # Executable documents that no transport in this file sends are LOW `graphql_document`
    # clues and never operations; exclusion lines are neither. The file keeps no GraphQL
    # transport, and its local stand-ins for the bundler helpers keep the analysis complete
    # (`must_not_be_partial`). Each line pairs with the value a misreading would publish.
    graphql_document_labels: list[dict[str, object]] = []
    graphql_document_lines.append(
        "var c=function(e){return e},i={gql:function(e){return e}},r={Ps:function(e){return e},"
        "ZP:function(e){return e}},o={Z:function(e){return e}},s={iv:function(e){return e}};"
    )
    for index, name in enumerate(("Alpha", "Bravo", "Charlie", "Delta", "Echo")):
        document_lines = [
            (
                f"var a{index},ga{index}=(0,i.gql)(a{index}||(a{index}=(0,o.Z)("
                f'["query GqlDocumentCorpus{name} {{ title }}"])));',
                f"query GqlDocumentCorpus{name}",
                True,
            ),
            (
                f"var b{index},gr{index}=(0,r.Ps)(b{index}||(b{index}=(0,o.Z)("
                f'["mutation ShapeDocumentCorpus{name} {{ save {{ id }} }}"])));',
                f"mutation ShapeDocumentCorpus{name}",
                True,
            ),
            (
                f"var gt{index}=r.ZP`subscription TemplateDocumentCorpus{name} "
                "{ feed { id } }`;",
                f"subscription TemplateDocumentCorpus{name}",
                True,
            ),
            (
                f'var gd{index}={{kind:"Document",definitions:[{{kind:"OperationDefinition",'
                f'operation:"query",name:{{kind:"Name",value:"ObjectDocumentCorpus{name}"}},'
                'selectionSet:{kind:"SelectionSet",selections:[{kind:"Field",'
                'name:{kind:"Name",value:"title"}}]}}]};',
                f"query ObjectDocumentCorpus{name}",
                True,
            ),
            (
                f"var f{index},gf{index}=(0,i.gql)(f{index}||(f{index}=(0,o.Z)("
                f'["fragment PartsDocumentCorpus{name} on Item {{ id }}"])));',
                "query {id}",
                False,
            ),
            (
                f"var gs{index}=r.ZP`type SchemaDocumentCorpus{name} {{ item: Item }}`;",
                "query {item}",
                False,
            ),
            (
                f"var l{index},gl{index}=(0,r.Ps)(l{index}||(l{index}=(0,o.Z)("
                f'["query the corpus {name.lower()} for {{ results }}"])));',
                "query the",
                False,
            ),
            (f"var gc{index}=(0,s.iv)`{{ color: red }}`;", "query {red}", False),
        ]
        for text, value, executable in document_lines:
            graphql_document_lines.append(text)
            line = len(graphql_document_lines)
            graphql_document_forbidden.append(
                {"category": "endpoint", "subtype": "graphql_operation", "value": value, "line": line}
            )
            if executable:
                graphql_document_labels.append(
                    {"category": "endpoint", "subtype": "graphql_document", "value": value, "line": line}
                )
            else:
                graphql_document_forbidden.append(
                    {"category": "endpoint", "subtype": "graphql_document", "value": value, "line": line}
                )
    cases.append(
        _case(
            "graphql-unattached-document-negative",
            _write_asset(
                root, "manual/graphql_unattached_document_negative.js", graphql_document_lines
            ),
            labels=graphql_document_labels,
            forbidden=graphql_document_forbidden,
            evaluated_categories=["endpoint"],
            evaluated_subtypes={"endpoint": ["graphql_document", "graphql_operation"]},
            negative_opportunities={
                "endpoint": 560,
                "endpoint/graphql_document": 270,
                "endpoint/graphql_operation": 290,
            },
            tags=["manual-adjudication", "unattached-document", "hard-zero"],
        )
    )

    typed_flow_lines: list[str] = []
    typed_flow_labels: list[dict[str, object]] = []
    for index in range(25):
        params_line = index * 2 + 1
        xhr_line = index * 2 + 2
        typed_flow_lines.extend(
            [
                (
                    f"function renderParams{index:03d}(){{target.innerHTML="
                    'new URLSearchParams(location.search).get("q");}'
                ),
                (
                    f"function renderXhr{index:03d}(){{const xhr{index:03d}="
                    f"new XMLHttpRequest();xhr{index:03d}.open("
                    f'"GET","/api/runtime/{index:03d}",false);xhr{index:03d}.send();'
                    f"target.innerHTML=xhr{index:03d}.responseText;}}"
                ),
            ]
        )
        typed_flow_labels.extend(
            [
                {
                    "category": "sink",
                    "subtype": "dom_html_sink",
                    "value": "innerHTML=",
                    "line": params_line,
                },
                {
                    "category": "sink",
                    "subtype": "taint_flow",
                    "value": "URL/location -> innerhtml=",
                    "line": params_line,
                    "expected_state": "confirmed",
                },
                {
                    "category": "sink",
                    "subtype": "dom_html_sink",
                    "value": "innerHTML=",
                    "line": xhr_line,
                },
                {
                    "category": "sink",
                    "subtype": "taint_flow",
                    "value": "server response -> innerhtml=",
                    "line": xhr_line,
                    "expected_state": "confirmed",
                },
            ]
        )
    cases.append(
        _case(
            "typed-web-flow-positive",
            _write_asset(root, "manual/typed_web_flow_positive.js", typed_flow_lines),
            labels=typed_flow_labels,
            evaluated_categories=["sink"],
            evaluated_subtypes={"sink": ["dom_html_sink", "taint_flow"]},
            tags=["manual-adjudication", "url-search-params", "xhr-lifecycle", "confirmed-flow"],
        )
    )

    typed_shadow_lines: list[str] = []
    for index in range(50):
        typed_shadow_lines.extend(
            [
                (
                    f"function localParams{index:03d}(){{class URLSearchParams"
                    '{get(){return "safe"}}target.innerHTML='
                    'new URLSearchParams(location.hash).get("q");}'
                ),
                (
                    f"function localXhr{index:03d}(){{class XMLHttpRequest"
                    '{send(){}get responseText(){return "safe"}}'
                    f"const xhr{index:03d}=new XMLHttpRequest();xhr{index:03d}.send();"
                    f"target.innerHTML=xhr{index:03d}.responseText;}}"
                ),
            ]
        )
    typed_shadow_labels = [
        {
            "category": "sink",
            "subtype": "dom_html_sink",
            "value": "innerHTML=",
            "line": index + 1,
        }
        for index in range(100)
    ]
    typed_shadow_lines.append(
        '(function(location){target.innerHTML=location.hash;})({hash:"safe"});'
    )
    lexical_shadow_line = len(typed_shadow_lines)
    typed_shadow_labels.append(
        {
            "category": "sink",
            "subtype": "dom_html_sink",
            "value": "innerHTML=",
            "line": lexical_shadow_line,
        }
    )
    cases.append(
        _case(
            "typed-web-flow-shadow-negative",
            _write_asset(root, "manual/typed_web_flow_shadow_negative.js", typed_shadow_lines),
            labels=typed_shadow_labels,
            forbidden=[
                *[
                    {
                        "category": "sink",
                        "subtype": "taint_flow",
                        "value": "URL/location -> innerhtml=",
                        "line": index * 2 + 1,
                        "metadata": {"confirmed": True},
                    }
                    for index in range(50)
                ],
                {
                    "category": "sink",
                    "subtype": "taint_flow",
                    "value": "URL/location -> innerhtml=",
                    "line": lexical_shadow_line,
                    "metadata": {"confirmed": True},
                },
                *[
                    {
                        "category": "sink",
                        "subtype": "taint_flow",
                        "value": "server response -> innerhtml=",
                        "line": index * 2 + 2,
                        "metadata": {"confirmed": True},
                    }
                    for index in range(50)
                ],
            ],
            evaluated_categories=["sink"],
            evaluated_subtypes={"sink": ["dom_html_sink", "taint_flow"]},
            negative_opportunities={
                "sink/taint_flow": 101,
                "sink/taint_flow@confirmed": 101,
                "sink/taint_flow@probable": 101,
            },
            tags=["manual-adjudication", "lexical-shadow", "hard-zero"],
        )
    )

    for quote_name, quote in (("double", '"'), ("single", "'")):
        value = "/api/invariant/profile"
        asset = _write_asset(
            root, f"generated/endpoint_quote_{quote_name}.js", [f"fetch({quote}{value}{quote});"]
        )
        cases.append(
            _case(
                f"endpoint-quote-{quote_name}",
                asset,
                labels=[{"category": "endpoint", "value": value, "method": "GET", "line": 1}],
                evaluated_categories=["endpoint"],
                semantic_group="endpoint-quote-invariance",
                tags=["quote-invariant", "order-invariant"],
            )
        )

    # A classified flow/flag/route does not prove arbitrary DOM, SDK, or
    # prototype effects. The operational gate pins each exact diagnostic below;
    # its strict parser, label, FP/FN and request-contract checks remain active.
    intentional_effect_boundaries = {
        "endpoint-category-negative", "flow-category-negative",
        "dom-sink-category-negative", "flag-sdk-positive",
        "flag-prose-negative", "flag-generic-method-negative", "upload-formdata-positive",
        "route-browser-router-positive", "modern-tsx-multidetector-positive",
        "minified-multidetector-positive",
        "dom-sink-safe-attribute-negative", "typed-web-flow-positive", "typed-web-flow-shadow-negative",
    }
    for case in cases:
        if case["case_id"] in intentional_effect_boundaries:
            case["completeness"] = {"must_not_be_partial": False}
            case["tags"] = [*case["tags"], "expected-incomplete"]

    referenced_assets = {str(case["asset"]).replace("\\", "/") for case in cases}
    for path in root.rglob("*"):
        if not path.is_file() or path.suffix.lower() not in CORPUS_SOURCE_SUFFIXES:
            continue
        if path.relative_to(root).as_posix() not in referenced_assets:
            path.unlink()

    manifest = root / "manifest.jsonl"
    manifest.write_text(
        "\n".join(json.dumps(case, sort_keys=True, allow_nan=False) for case in cases) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    gates = {
        "gates": [
            {
                "name": "known provider secret",
                "key": "secret/aws_access_key",
                "precision": 0.99,
                "recall": 1.0,
                "min_positives": 150,
                "min_negatives": 600,
                "min_positive_cases": 2,
                "min_negative_cases": 2,
                "hard_zero_fn": True,
            },
            {
                "name": "generic secret precision",
                "key": "secret/potential_secret",
                "precision": 0.95,
                "min_positives": 126,
                "min_negatives": 600,
                "min_positive_cases": 2,
                "min_negative_cases": 2,
            },
            {
                "name": "HTTP endpoint",
                "key": "endpoint",
                "precision": 0.97,
                "recall": 0.95,
                "min_positives": 100,
                "min_negatives": 600,
                "min_positive_cases": 6,
                "min_negative_cases": 3,
            },
            {
                "name": "request contract",
                "key": "endpoint/api_endpoint",
                "f1": 0.95,
                "min_positives": 125,
                "min_negatives": 500,
                "min_positive_cases": 3,
                "min_negative_cases": 1,
            },
            {
                "name": "request method accuracy",
                "key": "contract/method",
                "f1": 0.99,
                "min_positives": 125,
                "min_positive_cases": 3,
            },
            {
                "name": "request header accuracy",
                "key": "contract/headers",
                "f1": 0.95,
                "min_positives": 125,
                "min_positive_cases": 2,
            },
            {
                "name": "request auth accuracy",
                "key": "contract/auth",
                "f1": 0.95,
                "min_positives": 125,
                "min_positive_cases": 2,
            },
            {
                "name": "request query accuracy",
                "key": "contract/query_params",
                "f1": 0.95,
                "min_positives": 125,
                "min_positive_cases": 2,
            },
            {
                "name": "request body accuracy",
                "key": "contract/body",
                "f1": 0.95,
                "min_positives": 125,
                "min_positive_cases": 2,
            },
            {
                "name": "client route",
                "key": "endpoint/client_route",
                "precision": 0.95,
                "recall": 0.93,
                "min_positives": 150,
                "min_negatives": 600,
                "min_positive_cases": 2,
                "min_negative_cases": 3,
            },
            {
                "name": "confirmed flow",
                "key": "sink/taint_flow@confirmed",
                "precision": 0.99,
                "recall": 0.9,
                "min_positives": 127,
                "min_negatives": 504,
                "min_positive_cases": 3,
                "min_negative_cases": 5,
                "hard_zero_fp": True,
            },
            {
                "name": "probable flow",
                "key": "sink/taint_flow@probable",
                "f1": 0.9,
                "min_positives": 126,
                "min_negatives": 504,
                "min_positive_cases": 2,
                "min_negative_cases": 5,
            },
            {
                "name": "DOM HTML sink",
                "key": "sink/dom_html_sink",
                "precision": 0.97,
                "recall": 0.95,
                "min_positives": 757,
                "min_negatives": 600,
                "min_positive_cases": 10,
                "min_negative_cases": 2,
            },
            {
                "name": "evidence location",
                "key": "location",
                "f1": 0.99,
                "min_positives": 1_900,
                "min_positive_cases": 20,
            },
            {
                "name": "domain family",
                "key": "domain",
                "precision": 0.95,
                "recall": 0.95,
                "min_positives": 50,
                "min_negatives": 500,
                "min_positive_cases": 2,
                "min_negative_cases": 2,
            },
            {
                "name": "feature flag family",
                "key": "flag",
                "precision": 0.95,
                "recall": 0.95,
                "min_positives": 50,
                "min_negatives": 500,
                "min_positive_cases": 2,
                "min_negative_cases": 2,
            },
            {
                "name": "debug family",
                "key": "debug",
                "precision": 0.95,
                "recall": 0.95,
                "min_positives": 50,
                "min_negatives": 500,
                "min_positive_cases": 2,
                "min_negative_cases": 2,
            },
            {
                "name": "upload family",
                "key": "upload",
                "precision": 0.95,
                "recall": 0.95,
                "min_positives": 50,
                "min_negatives": 500,
                "min_positive_cases": 2,
                "min_negative_cases": 2,
            },
            {
                "name": "public configuration family",
                "key": "config",
                "precision": 0.95,
                "recall": 0.95,
                "min_positives": 50,
                "min_negatives": 500,
                "min_positive_cases": 2,
                "min_negative_cases": 2,
            },
            *[
                {
                    "name": f"public configuration {subtype}",
                    "key": f"config/{subtype}",
                    "precision": 0.95,
                    "recall": 0.95,
                    "min_positives": 50,
                    "min_negatives": 500,
                    "min_positive_cases": 2,
                    "min_negative_cases": 2,
                }
                for subtype in config_subtypes
            ],
            {
                "name": "chunk analyzer",
                "key": "endpoint/webpack_named_chunk",
                "precision": 0.95,
                "recall": 0.95,
                "min_positives": 50,
                "min_negatives": 500,
                "min_positive_cases": 2,
                "min_negative_cases": 2,
            },
        ]
    }
    (root / "gates.json").write_text(
        json.dumps(gates, indent=2, sort_keys=True, allow_nan=False) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    (root / "README.md").write_text(
        "# Detection release corpus\n\n"
        "Generated by `scripts/build_detection_corpus.py`. All credential-shaped values are "
        "deterministic, nonfunctional synthetic fixtures. `manifest.jsonl` is the ground truth and "
        "`gates.json` is enforced by `scripts/run_detection_metrics.py`. The committed "
        "`baseline.json` is enforced with `--fail-on-regression` and is updated only through "
        "`scripts/update_detection_baseline.py --output <reviewed-path>`. The repository-visible "
        "frozen set under `tests/heldout/` must not be described as an unseen statistical test "
        "set.\n",
        encoding="utf-8",
        newline="\n",
    )
    label_count = 0
    for case in cases:
        labels = case.get("labels")
        if isinstance(labels, list):
            label_count += len(labels)
    return len(cases), label_count


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=DEFAULT_ROOT)
    args = parser.parse_args(argv)
    case_count, label_count = build_corpus(args.root)
    print(
        json.dumps(
            {"corpus": str(args.root.resolve()), "cases": case_count, "labels": label_count},
            allow_nan=False,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
