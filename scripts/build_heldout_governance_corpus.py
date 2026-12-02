"""Build the deterministic 13-case frozen governance detection corpus."""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from scripts.build_detection_corpus import _base64_ascii, _case, _write_asset  # noqa: E402

DEFAULT_ROOT = REPO_ROOT / "tests" / "heldout" / "source" / "corpus"
PUBLIC_GATES = REPO_ROOT / "tests" / "corpus" / "gates.json"
CONFIG_SUBTYPES = (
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
)
HELDOUT_SSH_PUBLIC_KEY = (
    "sk-ssh-ed25519@openssh.com "
    "AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29tAAAAIDc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3"
    "Nzc3Nzc3Nzc3Nzc3AAAABHNzaDo="
)


@dataclass
class _CaseBuilder:
    case_id: str
    filename: str
    language: str = "javascript"
    lines: list[str] = field(default_factory=list)
    labels: list[dict[str, object]] = field(default_factory=list)
    categories: set[str] = field(default_factory=set)
    subtypes: dict[str, set[str]] = field(default_factory=dict)
    negatives: dict[str, int] = field(default_factory=dict)
    forbidden: list[dict[str, object]] = field(default_factory=list)
    tags: set[str] = field(default_factory=lambda: {"frozen-governance", "synthetic"})
    graph: dict[str, object] | None = None
    must_not_be_partial: bool = True

    def line(self, source: str) -> int:
        self.lines.append(source)
        return len(self.lines)

    def label(self, category: str, *, line: int, **values: object) -> None:
        label: dict[str, object] = {"category": category, "line": line, **values}
        self.labels.append(label)
        self.categories.add(category)
        subtype = values.get("subtype")
        if isinstance(subtype, str):
            self.subtypes.setdefault(category, set()).add(subtype)

    def evaluate(self, category: str, *subtypes: str) -> None:
        self.categories.add(category)
        self.subtypes.setdefault(category, set()).update(subtypes)

    def add_negative(self, key: str, count: int) -> None:
        self.negatives[key] = self.negatives.get(key, 0) + count

    def forbid(self, category: str, *, line: int, **values: object) -> None:
        self.forbidden.append({"category": category, "line": line, **values})

    def manifest_entry(self, root: Path) -> dict[str, object]:
        asset = _write_asset(root, f"generated/{self.filename}", self.lines)
        evaluated_subtypes = {
            category: sorted(values) for category, values in sorted(self.subtypes.items()) if values
        }
        return _case(
            self.case_id,
            asset,
            labels=self.labels,
            forbidden=self.forbidden,
            evaluated_categories=sorted(self.categories),
            evaluated_subtypes=evaluated_subtypes,
            negative_opportunities=dict(sorted(self.negatives.items())),
            tags=sorted(self.tags),
            graph=self.graph,
            language=self.language,
            must_not_be_partial=self.must_not_be_partial,
        )


def _add_safe_dom(builder: _CaseBuilder, count: int, prefix: str, variant: int) -> None:
    builder.evaluate("sink", "dom_html_sink", "taint_flow")
    for index in range(count):
        value = f"<span>frozen {prefix} {index:03d}</span>"
        if variant % 5 == 0:
            source = (
                f'let cleanMarkup{prefix}{index:03d}="{value}";'
                f"governancePane.innerHTML=cleanMarkup{prefix}{index:03d};"
            )
        elif variant % 5 == 1:
            source = (
                f'const cleanBox{prefix}{index:03d}={{markup:"{value}"}};'
                f"governancePane.innerHTML=cleanBox{prefix}{index:03d}.markup;"
            )
        elif variant % 5 == 2:
            source = (
                f'const cleanParts{prefix}{index:03d}=["{value}"];'
                f"governancePane.innerHTML=cleanParts{prefix}{index:03d}[0];"
            )
        elif variant % 5 == 3:
            source = (
                f'function cleanMarkup{prefix}{index:03d}(){{return "{value}";}}'
                f"governancePane.innerHTML=cleanMarkup{prefix}{index:03d}();"
            )
        else:
            source = (
                f'const cleanMap{prefix}{index:03d}=new Map([["markup","{value}"]]);'
                f'governancePane.innerHTML=cleanMap{prefix}{index:03d}.get("markup");'
            )
        line = builder.line(source)
        builder.label(
            "sink",
            subtype="dom_html_sink",
            value="innerHTML=",
            line=line,
        )


def _add_secret_positive(builder: _CaseBuilder, offset: int, *, row_style: bool = False) -> None:
    builder.evaluate("secret", "aws_access_key", "potential_secret")
    builder.line(
        "const frozenCredentialRegistry = [" if row_style else "const frozenCredentialRegistry = {"
    )
    for index in range(75):
        value = f"AKIA9{offset + index:015d}"
        line = builder.line(
            f'  [{index}, "{value}"],' if row_style else f'  cloudCredential{index:03d}: "{value}",'
        )
        builder.label(
            "secret",
            subtype="aws_access_key",
            value=value,
            line=line,
        )
    for index in range(63):
        value = f"Qv7N{offset + index:05d}Zx4P8mK2rT6wY9cH3sJ5dF1a"
        line = builder.line(
            f'  [{index + 75}, "{value}"],'
            if row_style
            else f'  sessionToken{index:03d}: "{value}",'
        )
        builder.label(
            "secret",
            subtype="potential_secret",
            value=value,
            line=line,
        )
    builder.line("];" if row_style else "};")


def _add_endpoint_negatives(builder: _CaseBuilder, count: int, prefix: str) -> None:
    builder.evaluate("endpoint", "api_endpoint", "client_route")
    for index in range(count):
        builder.line(
            f'const staticIllustration{prefix}{index:03d}="/media/{prefix}/icon-{index:03d}.svg";'
        )
    for index in range(200):
        builder.line(
            f'const breadcrumb{prefix}{index:03d}="workspace section {prefix} {index:03d}";'
        )
    builder.add_negative("endpoint", count)
    builder.add_negative("endpoint/client_route", 200)


def _add_contracts(builder: _CaseBuilder, start: int, count: int, variant: int) -> None:
    builder.evaluate("endpoint", "api_endpoint", "client_route")
    for index in range(start, start + count):
        value = f"/svc/governance/accounts/{index:03d}?cursor={index}"
        request = (
            f'governanceFetch("{value}",{{body:governanceStringify({{account:"frozen-{index:03d}"}}),'
            f'headers:{{Authorization:"Bearer synthetic","X-Governance":"batch-{index:03d}"}},'
            'method:"PATCH"})'
        )
        if variant == 0:
            source = f"void {request};"
        elif variant == 1:
            source = f"Promise.resolve({request});"
        else:
            source = f"{request}.catch(handleFrozenRequestError);"
        line = builder.line(source)
        builder.label(
            "endpoint",
            subtype="api_endpoint",
            value=value,
            method="PATCH",
            line=line,
            contract={
                "method": "PATCH",
                "headers": {"X-Governance": f"batch-{index:03d}"},
                "auth": {"scheme": "bearer", "in": "header"},
                "query_params": {"cursor": str(index)},
                "body": {"kind": "json", "shape": {"account": "string"}},
            },
        )


def _add_routes(builder: _CaseBuilder, start: int, count: int) -> None:
    builder.evaluate("endpoint", "api_endpoint", "client_route")
    for index in range(start, start + count):
        value = f"/workspace/frozen/review/{index:03d}"
        line = builder.line(
            f'const routes{index:03d}=[{{path:"{value}",component:Review{index:03d}}}];'
        )
        builder.label(
            "endpoint",
            subtype="client_route",
            value=value,
            line=line,
        )


def _add_direct_endpoints(builder: _CaseBuilder, count: int) -> None:
    builder.evaluate("endpoint", "api_endpoint")
    for index in range(count):
        value = f"/svc/frozen/catalog/{index:03d}"
        line = builder.line(f'governanceQueue(()=>governanceFetch("{value}",{{method:"GET"}}));')
        builder.label("endpoint", value=value, method="GET", line=line)


def _add_encoded_endpoint_semantics(builder: _CaseBuilder) -> None:
    builder.evaluate("endpoint", "api_endpoint")
    builder.evaluate("secret", "potential_secret")
    rows = (
        (
            "/frozen/encoded/direct",
            lambda encoded: f'fetch(atob("{encoded}"),{{method:"GET"}});',
        ),
        (
            "/frozen/encoded/parameter",
            lambda encoded: (
                "function decodeFrozenEndpoint(value){return atob(value)}"
                f'fetch(decodeFrozenEndpoint("{encoded}"),{{method:"GET"}});'
            ),
        ),
        (
            "/frozen/encoded/array",
            lambda encoded: (
                f'const frozenEncodedEndpoints=["{encoded}"];'
                'fetch(atob(frozenEncodedEndpoints[0]),{method:"GET"});'
            ),
        ),
        (
            "/frozen/encoded/object",
            lambda encoded: (
                f'const frozenEncodedEndpointMap={{admin:"{encoded}"}};'
                'fetch(atob(frozenEncodedEndpointMap.admin),{method:"GET"});'
            ),
        ),
        (
            "/frozen/encoded/optional",
            lambda encoded: f'fetch(atob?.("{encoded}"),{{method:"GET"}});',
        ),
    )
    for value, render in rows:
        encoded = _base64_ascii(value)
        line = builder.line(render(encoded))
        builder.label(
            "endpoint",
            subtype="api_endpoint",
            value=value,
            method="GET",
            line=line,
        )
        builder.forbid(
            "secret",
            subtype="potential_secret",
            value=encoded,
            line=line,
        )
    credential_value = "RnJvemVuOVRva2VuN1ZhbHVlMjlQ"
    decoded_credential_endpoint = f"/frozen/encoded/credential?access_token={credential_value}"
    encoded_credential_endpoint = _base64_ascii(decoded_credential_endpoint)
    credential_line = builder.line(
        f'fetch(atob("{encoded_credential_endpoint}"),{{method:"GET"}});'
    )
    builder.label(
        "endpoint",
        subtype="api_endpoint",
        value=decoded_credential_endpoint,
        method="GET",
        line=credential_line,
    )
    builder.label(
        "secret",
        subtype="potential_secret",
        value=encoded_credential_endpoint,
        line=credential_line,
    )
    builder.forbid(
        "endpoint",
        subtype="api_endpoint",
        value="/frozen/encoded/credential?access_token=***redacted***",
        line=credential_line,
    )
    builder.forbid(
        "secret",
        subtype="potential_secret",
        value=credential_value,
        line=credential_line,
    )
    builder.add_negative("endpoint", 1)
    builder.add_negative("endpoint/api_endpoint", 1)
    builder.add_negative("secret", len(rows) + 1)
    builder.add_negative("secret/potential_secret", len(rows) + 1)
    builder.tags.update({"encoded-static-endpoint", "hard-zero", "transformed-credential"})


def _add_encoded_endpoint_negatives(builder: _CaseBuilder) -> None:
    builder.evaluate("endpoint", "api_endpoint")
    rows = (
        (
            "/frozen/encoded/call-mutated",
            lambda encoded: f"atob.call=()=>'/not-api';fetch(atob.call(null,\"{encoded}\"));",
        ),
        (
            "/frozen/encoded/bind-mutated",
            lambda encoded: (
                "atob.bind=()=>()=>'/not-api';"
                "const frozenMutatedBoundAtob=atob.bind(null);"
                f'fetch(frozenMutatedBoundAtob("{encoded}"));'
            ),
        ),
        (
            "/frozen/encoded/stale-array",
            lambda encoded: (
                f"const values=[atob(\"{encoded}\")];values[0]='/assets/not-api.js';fetch(values[0]);"
            ),
        ),
        (
            "/frozen/encoded/eval-optional-poison",
            lambda encoded: f'eval?.("var atob=value=>value");fetch(atob?.("{encoded}"));',
        ),
    )
    for value, render in rows:
        line = builder.line(render(_base64_ascii(value)))
        builder.forbid(
            "endpoint",
            subtype="api_endpoint",
            value=value,
            line=line,
        )
    builder.add_negative("endpoint", len(rows))
    builder.add_negative("endpoint/api_endpoint", len(rows))
    builder.tags.add("atob-static-state")


def _add_sdk_entropy_semantics(
    *,
    launchdarkly: _CaseBuilder,
    split: _CaseBuilder,
    configcat: _CaseBuilder,
) -> None:
    rows = (
        (
            launchdarkly,
            "launchdarkly",
            "RnJvemVuTEQ5VmFyaWFudEtleTI5",
            lambda value: f'governanceFlags.variation("{value}",false);',
        ),
        (
            split,
            "splitio",
            "RnJvemVuU3BsaXQ5VmFyaWFudEtleTMx",
            lambda value: f'frozenSplitClient.getTreatment("{value}");',
        ),
        (
            configcat,
            "configcat",
            "RnJvemVuQ29uZmlnQ2F0OVZhcmlhbnRLZXk",
            lambda value: f'frozenConfigCatClient.getValue("{value}",false);',
        ),
    )
    split.line('import {SplitFactory} from "@splitsoftware/splitio";')
    split.line("const frozenSplitClient=SplitFactory().client();")
    configcat.line('import * as configcat from "configcat-js";')
    configcat_init_line = configcat.line(
        'const frozenConfigCatClient=configcat.getClient("synthetic-frozen-sdk-key");'
    )
    configcat.forbid(
        "flag",
        subtype="flag_sdk",
        value="synthetic-frozen-sdk-key",
        line=configcat_init_line,
    )
    configcat.add_negative("flag", 1)
    configcat.add_negative("flag/flag_sdk", 1)
    for builder, provider_tag, value, render in rows:
        builder.evaluate("flag", "flag_sdk")
        builder.evaluate("secret", "potential_secret")
        line = builder.line(render(value))
        builder.label("flag", subtype="flag_sdk", value=value, line=line)
        builder.forbid(
            "secret",
            subtype="potential_secret",
            value=value,
            line=line,
        )
        builder.add_negative("secret", 1)
        builder.add_negative("secret/potential_secret", 1)
        builder.tags.update({"hard-zero", provider_tag, "sdk-provenance"})


def _add_transpiled_final_routes(builder: _CaseBuilder) -> None:
    builder.evaluate("endpoint", "client_route")
    builder.evaluate("flag", "config_endpoint")
    compiled_line = builder.line(
        "var PATHS;(function(PATHS){"
        'PATHS["Admin"]="/frozen/compiled/admin-v1";'
        'PATHS["Settings"]="/frozen/compiled/settings";'
        'PATHS["Audit"]="/frozen/compiled/audit?tab=users";'
        'PATHS["Profile"]="/frozen/compiled/profile#security";'
        'PATHS["Admin"]="/frozen/compiled/admin-v2";'
        "})(PATHS||(PATHS={}));"
    )
    final_line = builder.line('PATHS["Admin"]="/frozen/compiled/admin-v3";')
    builder.label(
        "endpoint",
        subtype="client_route",
        value="/frozen/compiled/admin-v3",
        line=final_line,
    )
    builder.label(
        "endpoint",
        subtype="client_route",
        value="/frozen/compiled/settings",
        line=compiled_line,
    )
    builder.label(
        "endpoint",
        subtype="client_route",
        value="/frozen/compiled/audit?tab=users",
        line=compiled_line,
    )
    builder.label(
        "endpoint",
        subtype="client_route",
        value="/frozen/compiled/profile#security",
        line=compiled_line,
    )
    builder.forbid(
        "endpoint",
        subtype="client_route",
        value="/frozen/compiled/admin-v1",
        line=compiled_line,
    )
    builder.forbid(
        "endpoint",
        subtype="client_route",
        value="/frozen/compiled/admin-v2",
        line=compiled_line,
    )
    snapshot_line = builder.line(
        'let frozenRoutePrefix="/frozen/snapshot/v1";'
        'frozenRoutePrefix="/frozen/snapshot/v2";'
        "const FROZEN_ROUTES=["
        'frozenRoutePrefix+"/admin",frozenRoutePrefix+"/settings"];'
    )
    for suffix in ("admin", "settings"):
        builder.label(
            "endpoint",
            subtype="client_route",
            value=f"/frozen/snapshot/v2/{suffix}",
            line=snapshot_line,
        )
        builder.forbid(
            "endpoint",
            subtype="client_route",
            value=f"/frozen/snapshot/v1/{suffix}",
            line=snapshot_line,
        )
    for value, value_line in (
        ("/settings", snapshot_line),
        ("/frozen/compiled/settings", compiled_line),
        ("/frozen/compiled/audit?tab=users", compiled_line),
        ("/frozen/compiled/profile#security", compiled_line),
        ("/frozen/snapshot/v2/settings", snapshot_line),
    ):
        builder.forbid(
            "flag",
            subtype="config_endpoint",
            value=value,
            line=value_line,
        )
    builder.add_negative("endpoint", 4)
    builder.add_negative("endpoint/client_route", 4)
    builder.add_negative("flag", 5)
    builder.add_negative("flag/config_endpoint", 5)
    builder.tags.update({"final-state", "hard-zero", "transpiled-enum"})


def _add_object_route_semantics(builder: _CaseBuilder) -> None:
    builder.evaluate("endpoint", "client_route")
    line = builder.line(
        'const Pages={Admin:"/frozen/object/admin",Settings:"/frozen/object/settings"};'
    )
    for value in ("/frozen/object/admin", "/frozen/object/settings"):
        builder.label(
            "endpoint",
            subtype="client_route",
            value=value,
            line=line,
        )
    line = builder.line(
        "const PATHS=Object.freeze("
        '{Audit:"/frozen/object-freeze/audit",'
        'Billing:"/frozen/object-freeze/billing"});'
    )
    for value in (
        "/frozen/object-freeze/audit",
        "/frozen/object-freeze/billing",
    ):
        builder.label(
            "endpoint",
            subtype="client_route",
            value=value,
            line=line,
        )
    builder.tags.update({"object-freeze", "semantic-route-catalog"})


def _add_dynamic_route_semantics(builder: _CaseBuilder) -> None:
    builder.evaluate("endpoint", "client_route")
    line = builder.line(
        "var AppNavigation;(function(AppNavigation){"
        'AppNavigation["Admin"]="/frozen/dynamic/admin-v1";'
        'AppNavigation["Settings"]="/frozen/dynamic/settings";'
        "})(AppNavigation||(AppNavigation={}));"
    )
    dynamic_line = builder.line('AppNavigation[dynamicRouteMember]="/frozen/dynamic/admin-v2";')
    for value, value_line in (
        ("/frozen/dynamic/admin-v1", line),
        ("/frozen/dynamic/settings", line),
        ("/frozen/dynamic/admin-v2", dynamic_line),
    ):
        builder.forbid(
            "endpoint",
            subtype="client_route",
            value=value,
            line=value_line,
        )
    negative_rows = (
        (
            '{const Pages={Query:"?tab=frozen",Fragment:"#security"};}',
            ("?tab=frozen", "#security"),
        ),
        (
            '{const PATHS={Logo:"/assets/frozen.svg?v=1",App:"/assets/frozen.js#main"};}',
            ("/assets/frozen.svg?v=1", "/assets/frozen.js#main"),
        ),
        (
            '{const AppNavigation={Admin:"/frozen/negative/admin",Ready:"ready"};}',
            ("/frozen/negative/admin",),
        ),
        (
            '{const Pages={Only:"/frozen/negative/single"};}',
            ("/frozen/negative/single",),
        ),
    )
    for source, values in negative_rows:
        negative_line = builder.line(source)
        for value in values:
            builder.forbid(
                "endpoint",
                subtype="client_route",
                value=value,
                line=negative_line,
            )
    builder.add_negative("endpoint", 9)
    builder.add_negative("endpoint/client_route", 9)
    builder.must_not_be_partial = False
    builder.tags.update(
        {
            "expected-incomplete",
            "route-catalog-dynamic-mutation",
        }
    )


def _add_typescript_route_semantics(builder: _CaseBuilder) -> None:
    builder.evaluate("endpoint", "client_route")
    line = builder.line(
        'enum Pages { Admin="/frozen/pages/admin", Settings="/frozen/pages/settings", '
        'Audit="/frozen/pages/audit?tab=users", '
        'Login="/frozen/pages/login?redirect=https://example.test/after" }'
    )
    for value in (
        "/frozen/pages/admin",
        "/frozen/pages/settings",
        "/frozen/pages/audit?tab=users",
        "/frozen/pages/login?redirect=https://example.test/after",
    ):
        builder.label("endpoint", subtype="client_route", value=value, line=line)
    line = builder.line(
        'export enum PATHS { Audit="/frozen/paths/audit", Billing="/frozen/paths/billing", '
        'Profile="/frozen/paths/profile#security" }'
    )
    for value in (
        "/frozen/paths/audit",
        "/frozen/paths/billing",
        "/frozen/paths/profile#security",
    ):
        builder.label("endpoint", subtype="client_route", value=value, line=line)
    line = builder.line(
        'enum Status { Admin="/frozen/status/admin", Ready="/frozen/status/ready" }'
    )
    for value in ("/frozen/status/admin", "/frozen/status/ready"):
        builder.forbid(
            "endpoint",
            subtype="client_route",
            value=value,
            line=line,
        )
    builder.add_negative("endpoint", 2)
    builder.add_negative("endpoint/client_route", 2)
    builder.tags.update({"hard-zero", "typescript-enum"})


def _add_lexical_shadow_semantics(builder: _CaseBuilder) -> None:
    builder.evaluate("sink", "dom_html_sink", "taint_flow")
    line = builder.line(
        '(function(location){governancePane.innerHTML=location.hash;})({hash:"safe"});'
    )
    builder.label(
        "sink",
        subtype="dom_html_sink",
        value="innerHTML=",
        line=line,
    )
    builder.forbid(
        "sink",
        subtype="taint_flow",
        value="URL/location -> innerhtml=",
        line=line,
        metadata={"confirmed": True},
    )
    builder.add_negative("sink/taint_flow", 1)
    builder.add_negative("sink/taint_flow@confirmed", 1)
    builder.add_negative("sink/taint_flow@probable", 1)
    builder.tags.update({"hard-zero", "lexical-shadow"})


def _add_confirmed_flows(builder: _CaseBuilder, start: int, count: int) -> None:
    builder.evaluate("sink", "dom_html_sink", "taint_flow")
    for index in range(start, start + count):
        line = builder.line(
            f"function paintFrozen{index:03d}(){{governancePane.innerHTML=window.location.hash;}}"
        )
        builder.label(
            "sink",
            subtype="taint_flow",
            value="URL/location -> innerhtml=",
            expected_state="confirmed",
            line=line,
        )
        builder.label(
            "sink",
            subtype="dom_html_sink",
            value="innerHTML=",
            line=line,
        )


def _add_probable_flows(builder: _CaseBuilder, start: int, count: int) -> None:
    builder.evaluate("sink", "dom_html_sink", "taint_flow")
    for index in range(start, start + count):
        line = builder.line(
            f"function stageFrozen{index:03d}(enabled){{let fragment;if(enabled)"
            f"{{fragment=location.search;}}governancePane.innerHTML=fragment;}}"
        )
        builder.label(
            "sink",
            subtype="taint_flow",
            value="URL/location -> innerhtml=",
            expected_state="probable",
            line=line,
        )
        builder.label(
            "sink",
            subtype="dom_html_sink",
            value="innerHTML=",
            line=line,
        )


def _add_positive_families(builder: _CaseBuilder, variant: int) -> None:
    builder.evaluate("domain", "link_local_ip", "internal_domain")
    builder.evaluate("flag", "feature_flag", "flag_sdk")
    builder.evaluate("debug", "debugger_statement", "source_map_reference")
    builder.evaluate("upload", "file_upload", "client_side_file_validation")
    builder.evaluate("endpoint", "webpack_named_chunk")
    if variant == 0:
        builder.evaluate("secret", "potential_secret")
        builder.add_negative("secret", 25)
        builder.add_negative("secret/potential_secret", 25)
        builder.tags.update({"confirmed-secret-fp", "hard-zero"})
        for index in range(25):
            value = f"169.254.{index + 30}.{index + 80}"
            line = builder.line(f'const governanceProbe{index:03d}="http://{value}/ready";')
            builder.label("domain", subtype="link_local_ip", value=value, line=line)
        for index in range(25):
            value = f"feature_flag_governance_review_{index:03d}"
            line = builder.line(f'const governanceFlag{index:03d}="{value}";')
            builder.label("flag", subtype="feature_flag", value=value, line=line)
            builder.forbid(
                "secret",
                subtype="potential_secret",
                value=value,
                line=line,
            )
        for index in range(25):
            line = builder.line(f"function frozenInspect{index:03d}(){{void 0;debugger;}}")
            builder.label("debug", subtype="debugger_statement", value="debugger", line=line)
        for index in range(25):
            line = builder.line(
                f'const frozenForm{index:03d}=new FormData();frozenForm{index:03d}.append("file",blob{index:03d});'
            )
            builder.label("upload", subtype="file_upload", value="new FormData()", line=line)
        quote = '"'
        chunk_prefix = "governance-a"
    else:
        for index in range(25):
            value = f"review-{index:03d}.governance.internal"
            line = builder.line(f'const governanceService{index:03d}="https://{value}/ready";')
            builder.label("domain", subtype="internal_domain", value=value, line=line)
        builder.line('import * as LDClient from "launchdarkly-js-client-sdk";')
        builder.line('const governanceFlags=LDClient.initialize("synthetic-governance");')
        for index in range(25):
            value = f"frozen-review-{index:03d}"
            line = builder.line(f'governanceFlags.variation("{value}",false);')
            builder.label("flag", subtype="flag_sdk", value=value, line=line)
        for index in range(25):
            value = f"frozen-governance-{index:03d}.js.map"
            line = builder.line(f"//# sourceMappingURL={value}")
            builder.label("debug", subtype="source_map_reference", value=value, line=line)
        for index in range(25):
            line = builder.line(
                f'const frozenPolicy{index:03d}={{allowedExt:["webp","avif"],maxSize:{index + 2}000}};'
            )
            builder.label(
                "upload",
                subtype="client_side_file_validation",
                value="allowedExt",
                line=line,
            )
        quote = "'"
        chunk_prefix = "governance-b"
    for index in range(25):
        value = f"{chunk_prefix}-{index:03d} -> ./FrozenPanel{variant}{index:03d}"
        line = builder.line(
            f"void import(/* webpackChunkName: {quote}{chunk_prefix}-{index:03d}{quote} */ "
            f"{quote}./FrozenPanel{variant}{index:03d}{quote});"
        )
        builder.label(
            "endpoint",
            subtype="webpack_named_chunk",
            value=value,
            line=line,
        )


def _add_family_negatives(builder: _CaseBuilder, count: int, prefix: str) -> None:
    for category in ("domain", "flag", "debug", "upload"):
        builder.evaluate(category)
        builder.add_negative(category, count)
    builder.evaluate("endpoint", "webpack_named_chunk")
    builder.add_negative("endpoint/webpack_named_chunk", count)
    for index in range(count):
        builder.line(
            f'const governanceControl{prefix}{index:03d}={{label:"review control {prefix} {index:03d}",enabled:false}};'
        )


def _add_secret_negatives(builder: _CaseBuilder, count: int, prefix: str) -> None:
    builder.evaluate("secret", "aws_access_key", "potential_secret")
    builder.add_negative("secret", count)
    builder.add_negative("secret/aws_access_key", count)
    builder.add_negative("secret/potential_secret", count)
    for index in range(count):
        builder.line(f'const helpText{prefix}{index:03d}="review guidance item {index:03d}";')


def _add_dom_negatives(builder: _CaseBuilder, count: int, prefix: str) -> None:
    builder.evaluate("sink", "dom_html_sink")
    builder.add_negative("sink", count)
    builder.add_negative("sink/dom_html_sink", count)
    for index in range(count):
        builder.line(f'governancePane.textContent="safe review text {prefix} {index:03d}";')


def _add_public_config_positive(
    builder: _CaseBuilder,
    *,
    count: int,
    variant: int,
) -> None:
    builder.evaluate("config", *CONFIG_SUBTYPES)
    for index in range(count):
        stem = f"frozen-{variant}-{index:03d}"
        oauth = (
            f"{8_500_000_000_000 + variant * 100 + index}-"
            f"heldout{variant}{index:02d}client.apps.googleusercontent.com"
        )
        stripe = f"pk_live_{variant + 8:02x}{index:022x}"
        twilio_key = f"SK{(1 << 123) + variant * 100 + index:032x}"
        twilio_account = f"AC{(1 << 122) + variant * 100 + index:032x}"
        database = f"{stem}.asia-southeast1.firebasedatabase.app"
        storage = f"{stem}.appspot.com" if variant == 0 else f"{stem}.firebasestorage.app"
        newrelic = f"NRJS-{(1 << 70) + variant * 100 + index:019x}"
        sentry_region = "us" if variant == 0 else "de"
        sentry = (
            f"https://{(1 << 126) + variant * 100 + index:032x}@"
            f"o{910 + variant * 100 + index}.ingest.{sentry_region}.sentry.io/"
            f"{1200 + variant * 100 + index}"
        )
        auth0_region = "ca" if variant == 0 else "uk"
        auth0 = f"{stem}.{auth0_region}.auth0.com"
        if variant == 0:
            rows = (
                (
                    f'frozenProviders.set("oauth-{index:03d}",Object.freeze({{clientId:"{oauth}"}}));',
                    "google_oauth_client",
                    oauth,
                ),
                (
                    f'frozenProviders.set("stripe-{index:03d}",Object.freeze({{publishable:"{stripe}"}}));',
                    "stripe_publishable_key",
                    stripe,
                ),
                (
                    f'frozenProviders.set("twilio-key-{index:03d}",Object.freeze({{sid:"{twilio_key}"}}));',
                    "twilio_api_key_sid",
                    twilio_key,
                ),
                (
                    f'frozenProviders.set("twilio-account-{index:03d}",Object.freeze({{sid:"{twilio_account}"}}));',
                    "twilio_account_sid",
                    twilio_account,
                ),
                (
                    f'frozenProviders.set("database-{index:03d}",Object.freeze({{databaseURL:"{database}"}}));',
                    "firebase_database_url",
                    database,
                ),
                (
                    f'frozenProviders.set("storage-{index:03d}",Object.freeze({{storageBucket:"{storage}"}}));',
                    "firebase_storage_url",
                    storage,
                ),
                (
                    f'frozenProviders.set("browser-{index:03d}",Object.freeze({{browserKey:"{newrelic}"}}));',
                    "newrelic_browser_key",
                    newrelic,
                ),
                (
                    f'frozenProviders.set("sentry-{index:03d}",Object.freeze({{dsn:"{sentry}"}}));',
                    "sentry_dsn",
                    sentry,
                ),
                (
                    f'frozenProviders.set("auth-{index:03d}",Object.freeze({{domain:"{auth0}"}}));',
                    "auth0_domain",
                    auth0,
                ),
                (
                    f'frozenProviders.set("ssh-{index:03d}",Object.freeze({{publicKey:"{HELDOUT_SSH_PUBLIC_KEY}"}}));',
                    "ssh_public_key",
                    HELDOUT_SSH_PUBLIC_KEY,
                ),
                (
                    f'frozenProviders.set("service-{index:03d}",Object.freeze({{"type":"service_account",project_id:"{stem}"}}));',
                    "google_service_account",
                    "service_account",
                ),
            )
        else:
            rows = (
                (
                    f'function frozenOauth{index:03d}(){{return Object.seal({{clientId:"{oauth}"}});}}',
                    "google_oauth_client",
                    oauth,
                ),
                (
                    f'function frozenStripe{index:03d}(){{return Object.seal({{publishable:"{stripe}"}});}}',
                    "stripe_publishable_key",
                    stripe,
                ),
                (
                    f'function frozenTwilioKey{index:03d}(){{return Object.seal({{sid:"{twilio_key}"}});}}',
                    "twilio_api_key_sid",
                    twilio_key,
                ),
                (
                    f'function frozenTwilioAccount{index:03d}(){{return Object.seal({{sid:"{twilio_account}"}});}}',
                    "twilio_account_sid",
                    twilio_account,
                ),
                (
                    f'function frozenDatabase{index:03d}(){{return Object.seal({{databaseURL:"{database}"}});}}',
                    "firebase_database_url",
                    database,
                ),
                (
                    f'function frozenStorage{index:03d}(){{return Object.seal({{storageBucket:"{storage}"}});}}',
                    "firebase_storage_url",
                    storage,
                ),
                (
                    f'function frozenBrowser{index:03d}(){{return Object.seal({{browserKey:"{newrelic}"}});}}',
                    "newrelic_browser_key",
                    newrelic,
                ),
                (
                    f'function frozenSentry{index:03d}(){{return Object.seal({{dsn:"{sentry}"}});}}',
                    "sentry_dsn",
                    sentry,
                ),
                (
                    f'function frozenAuth{index:03d}(){{return Object.seal({{domain:"{auth0}"}});}}',
                    "auth0_domain",
                    auth0,
                ),
                (
                    f'function frozenSsh{index:03d}(){{return Object.seal({{publicKey:"{HELDOUT_SSH_PUBLIC_KEY}"}});}}',
                    "ssh_public_key",
                    HELDOUT_SSH_PUBLIC_KEY,
                ),
                (
                    f'function frozenService{index:03d}(){{return Object.seal({{"type":"service_account",project_id:"{stem}"}});}}',
                    "google_service_account",
                    "service_account",
                ),
            )
        for source, subtype, value in rows:
            line = builder.line(source)
            builder.label("config", subtype=subtype, value=value, line=line)


def _add_public_config_negatives(
    builder: _CaseBuilder,
    *,
    count: int,
    variant: int,
) -> None:
    builder.evaluate("config", *CONFIG_SUBTYPES)
    builder.add_negative("config", count)
    for subtype in CONFIG_SUBTYPES:
        builder.add_negative(f"config/{subtype}", count)
    lookalikes = (
        "review.tenant-heldout.auth0.com",
        "tenant-heldout.eu-9.auth0.com",
        "review.frozen.firebaseio.com",
        "frozen.us-central1.firebasedatabase.app",
        "frozen.firebasestorage.googleapis.com",
        "frozen.appspot.com",
        "review.8500000000000-heldoutclient.apps.googleusercontent.com",
        "xpk_live_abcdef0123456789ABCDEF01",
        "SK0123456789abcdef0123456789abcdeg",
        "AC0123456789abcdef0123456789abcdeZ",
        "xNRJS-0123456789abcdef012",
        "https://0123456789abcdef0123456789abcdef@evil.o912.ingest.us.sentry.io/1200",
        "ssh-rsa AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29tAAAAIDc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3AAAABHNzaDo=",
        "service_account",
    )
    if variant == 0:
        builder.line("const frozenProviderReview = new Map();")
        for index in range(count):
            value = lookalikes[index % len(lookalikes)]
            fields = f'provider:"review",identifier:"{value}"'
            builder.line(
                f'frozenProviderReview.set("row-{index:03d}",'
                f"Object.freeze({{{fields},approved:false}}));"
            )
        return

    for index in range(count):
        review = lookalikes[(index * 3) % len(lookalikes)]
        builder.line(
            f'governanceConfigNotes.set("note-{index:03d}",'
            f'Object.seal({{review:"{review}",publicIdentifier:false}}));'
        )


def _load_heldout_gates() -> dict[str, Any]:
    raw = json.loads(PUBLIC_GATES.read_text(encoding="utf-8"))
    if not isinstance(raw, dict) or not isinstance(raw.get("gates"), list):
        raise ValueError("public release gate profile is invalid")
    public_gates = raw["gates"]
    if not all(isinstance(gate, dict) for gate in public_gates):
        raise ValueError("public release gate profile is invalid")
    result: dict[str, Any] = {
        "gates": [dict(gate) for gate in public_gates],
    }
    location_gate = next(
        (gate for gate in result["gates"] if gate.get("key") == "location"),
        None,
    )
    if not isinstance(location_gate, dict) or location_gate.get("min_positive_cases") != 20:
        raise ValueError("unexpected public location diversity contract")
    location_gate["min_positive_cases"] = 13
    config_gate = next(
        (gate for gate in result["gates"] if gate.get("key") == "config"),
        None,
    )
    expected_config_contract = {
        "min_positive_cases": 2,
        "min_positives": 50,
        "min_negative_cases": 2,
        "min_negatives": 500,
    }
    if not isinstance(config_gate, dict) or any(
        config_gate.get(key) != value for key, value in expected_config_contract.items()
    ):
        raise ValueError("unexpected public config diversity contract")
    return result


def build_corpus(root: Path) -> tuple[int, int]:
    root = root.resolve()
    cases = [
        _CaseBuilder("governance-credential-object-a", "credential_object_a.js"),
        _CaseBuilder("governance-credential-object-b", "credential_object_b.js"),
        _CaseBuilder("governance-contract-batch-a", "contract_batch_a.js"),
        _CaseBuilder("governance-contract-batch-b", "contract_batch_b.js"),
        _CaseBuilder("governance-contract-batch-c", "contract_batch_c.js"),
        _CaseBuilder("governance-endpoint-batch", "endpoint_batch.js"),
        _CaseBuilder("governance-surface-a", "surface_a.js"),
        _CaseBuilder("governance-surface-b", "surface_b.js"),
        _CaseBuilder("governance-confirmed-boundary", "confirmed_boundary.js"),
        _CaseBuilder("governance-probable-a", "probable_a.js"),
        _CaseBuilder("governance-probable-b", "probable_b.js"),
        _CaseBuilder("governance-config-public", "config_public.js"),
        _CaseBuilder(
            "governance-config-negative",
            "config_negative.ts",
            language="typescript",
        ),
    ]

    # These reviewed fixtures retain opaque host effects and their exact diagnostics.
    # The artifact contract test pins all events; parser and label gates remain strict.
    reviewed_incomplete = {
        "governance-config-negative",
        "governance-config-public",
        "governance-confirmed-boundary",
        "governance-contract-batch-a",
        "governance-contract-batch-b",
        "governance-contract-batch-c",
        "governance-credential-object-a",
        "governance-credential-object-b",
        "governance-endpoint-batch",
        "governance-probable-a",
        "governance-probable-b",
        "governance-surface-a",
        "governance-surface-b",
    }
    for builder in cases:
        if builder.case_id in reviewed_incomplete:
            builder.must_not_be_partial = False
            builder.tags.add("expected-incomplete")

    capture_prefix = (
        "const governanceFetch=fetch,governanceStringify=JSON.stringify,"
        "governanceQueue=queueMicrotask;"
    )
    for builder in cases[2:5]:
        builder.line(capture_prefix)
    # Decoder-positive calls precede opaque DOM writes and callback registration.
    _add_encoded_endpoint_semantics(cases[5])
    cases[5].line(capture_prefix)

    for index, builder in enumerate(cases[:11]):
        _add_safe_dom(
            builder,
            102 if index < 5 else 46,
            chr(ord("a") + index),
            index,
        )
    _add_secret_positive(cases[0], 10_000)
    _add_secret_positive(cases[1], 20_000, row_style=True)
    _add_endpoint_negatives(cases[0], 200, "a")
    _add_endpoint_negatives(cases[1], 200, "b")
    for builder in cases[:5]:
        builder.add_negative("sink/taint_flow", 102)
        builder.add_negative("sink/taint_flow@confirmed", 102)
        builder.add_negative("sink/taint_flow@probable", 102)

    for variant, (builder, start, count) in enumerate(
        zip(cases[2:5], (0, 42, 84), (42, 42, 41), strict=True)
    ):
        _add_contracts(builder, start, count, variant)
    for builder, start in zip(cases[2:5], (0, 50, 100), strict=True):
        _add_routes(builder, start, 50)
    _add_direct_endpoints(cases[5], 100)
    _add_transpiled_final_routes(cases[2])
    _add_object_route_semantics(cases[3])
    _add_encoded_endpoint_negatives(cases[3])
    _add_confirmed_flows(cases[6], 0, 43)
    _add_confirmed_flows(cases[7], 43, 42)
    _add_confirmed_flows(cases[8], 85, 42)
    _add_lexical_shadow_semantics(cases[8])
    _add_probable_flows(cases[9], 0, 63)
    _add_probable_flows(cases[10], 63, 63)
    _add_positive_families(cases[6], 0)
    _add_positive_families(cases[7], 1)
    _add_sdk_entropy_semantics(
        launchdarkly=cases[7],
        split=cases[6],
        configcat=cases[11],
    )
    _add_public_config_positive(cases[7], count=25, variant=1)
    _add_public_config_positive(cases[11], count=25, variant=0)
    cases[6].graph = {
        "required_edge_types": ["same_file"],
        "min_edges": 1,
        "permutation_invariant": True,
    }

    _add_secret_negatives(cases[8], 300, "a")
    _add_secret_negatives(cases[9], 300, "b")
    _add_endpoint_negatives(cases[8], 500, "c")
    cases[8].add_negative("endpoint/api_endpoint", 500)
    _add_family_negatives(cases[8], 250, "a")
    _add_family_negatives(cases[9], 250, "b")
    _add_dom_negatives(cases[8], 300, "a")
    _add_dom_negatives(cases[9], 300, "b")
    _add_public_config_negatives(cases[10], count=250, variant=1)
    _add_safe_dom(cases[12], 1, "n", 4)
    _add_public_config_negatives(cases[12], count=250, variant=0)
    _add_typescript_route_semantics(cases[12])
    _add_dynamic_route_semantics(cases[10])

    root.mkdir(parents=True, exist_ok=True)
    manifest_entries = [builder.manifest_entry(root) for builder in cases]
    referenced = {str(entry["asset"]) for entry in manifest_entries}
    for path in (root / "generated").glob("*"):
        if path.is_file() and path.relative_to(root).as_posix() not in referenced:
            path.unlink()
    (root / "manifest.jsonl").write_text(
        "\n".join(json.dumps(entry, allow_nan=False, sort_keys=True) for entry in manifest_entries)
        + "\n",
        encoding="utf-8",
        newline="\n",
    )
    (root / "gates.json").write_text(
        json.dumps(_load_heldout_gates(), allow_nan=False, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    label_count = sum(len(builder.labels) for builder in cases)
    return len(cases), label_count


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=DEFAULT_ROOT)
    args = parser.parse_args(argv)
    case_count, label_count = build_corpus(args.root)
    print(json.dumps({"case_count": case_count, "label_count": label_count}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
