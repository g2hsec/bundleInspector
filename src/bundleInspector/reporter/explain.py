"""Human-readable 'why is this a risk' + source->sink flow + highlighted code snippet.

Pure presentation over a Finding, used by the HTML reporter to make each result legible at a glance:
- explain_finding()  -> {why, impact, fix} plain-language risk explanation (keyed by value_type,
                        category fallback) so the reader sees WHY it was flagged, not just a label.
- flow_steps()       -> structured SOURCE -> tainted value -> SINK steps for a taint_flow, so the
                        connection between the code and the finding is explicit.
- highlight_snippet()-> the code snippet with real line numbers, the offending line marked, and the
                        matched token(s) wrapped in <mark> -- so the snippet visibly ties to the finding.

Everything is defensive: rendering a report must never raise on odd/missing data.
"""

from __future__ import annotations

import html as _html
from typing import Any

from bundleInspector.core.finding_semantics import is_route_inventory_finding
from bundleInspector.storage.models import Finding

_ROUTE_INVENTORY_EXPLAIN = (
    "A client-side route declaration or inferred route was discovered in the bundle. "
    "This is navigation inventory, not a server API or proof that an HTTP request is issued.",
    "It maps routes shipped in the app, including entries that may never be called or reached. "
    "Runtime reachability is not assessed.",
    "Treat the route as inventory and validate server-side authorization for sensitive functionality. "
    "Do not infer runtime exposure or reachability from the route declaration alone.",
)

# value_type -> (why, impact, fix). Most specific; falls back to _CATEGORY_EXPLAIN by category.
_EXPLAIN: dict[str, tuple[str, str, str]] = {
    # --- sinks / dataflow (XSS) ---
    "taint_flow": (
        "Static analysis linked an input source to a sink. The flow can be exact or approximate; runtime execution has not been verified.",
        "Potential XSS or code injection depends on attacker control, the sink context, sanitization, and reachability. A static flow alone does not establish exploitation.",
        "Review the source-to-sink path and validate the relevant input and sink controls before deciding remediation.",
    ),
    "dom_html_sink": (
        "Dynamic data is written into the page as raw HTML (innerHTML / .html() / document.write).",
        "If any part of that data is attacker-controlled it becomes DOM XSS.",
        "Prefer textContent/.text(); if HTML is required, sanitize with DOMPurify first.",
    ),
    "dom_attr_sink": (
        "Dynamic data is written into a DOM attribute (e.g. src/href) that can execute or redirect.",
        "A `javascript:` URL or attacker-controlled src can run script or exfiltrate data.",
        "Validate the scheme/host (allow only http/https), or set the attribute from a fixed allow-list.",
    ),
    "dom_attr_injection": (
        "An attribute value is built from dynamic data and injected into the DOM.",
        "Attribute-break-out or a dangerous scheme can lead to XSS or open redirect.",
        "Encode the value for the attribute context and restrict allowed schemes.",
    ),
    "code_eval_sink": (
        "Dynamic data flows into a code-execution sink (eval / new Function / setTimeout(string)).",
        "If an attacker can control executable input and reach this sink, code injection may result. Runtime execution and exploitability are unverified.",
        "Remove eval/Function-on-strings; use a parser or a fixed dispatch table instead.",
    ),
    "open_redirect": (
        "Dynamic data flows into client-side navigation (location.href / location.assign / "
        "location.replace / window.open).",
        "An attacker-selected destination may enable an open redirect, or an accepted script URL may enable XSS. "
        "The permitted schemes, destination controls and runtime behavior require verification.",
        "Allow only same-origin or an allow-listed set of destinations; reject `javascript:`/`data:` "
        "schemes and absolute off-site URLs.",
    ),
    "alert_call": (
        "A debug/PoC alert() call was left in the shipped bundle.",
        "Low direct risk, but often marks unfinished code or a former XSS test point.",
        "Remove before release.",
    ),
    # --- upload ---
    "client_side_file_validation": (
        "File-type or extension checks appear in client-side JavaScript. Server-side validation has not been assessed.",
        "Client checks can be bypassed. A vulnerability requires a corresponding failure of server-side validation or storage controls.",
        "Re-validate type, extension AND content server-side -- never trust client checks.",
    ),
    # --- secrets ---
    "potential_secret": (
        "A string matched a credential heuristic. Any recorded source role describes its declared use, not its validity or sensitivity.",
        "The value may be a credential, public configuration, or ordinary data. Validity, privileges, and security impact remain unverified.",
        "Identify the value's purpose and owner. If it is confirmed to be a private credential, revoke or rotate it and remove it from client code.",
    ),
    "private_key": (
        "A private-key pattern appears in client-side JavaScript; inspect whether it contains usable key material or only a marker or fixture.",
        "If valid private key material is exposed, systems relying on that key may be affected. Key use and privileges are unverified.",
        "Confirm the material and owner; revoke or rotate exposed private keys and keep them server-side.",
    ),
    # --- endpoints (attack surface, not a vuln by itself) ---
    "api_path": (
        "An API-shaped string was discovered in the bundle.",
        "This location clue is not a vulnerability by itself. Its use as a request, server availability, and security impact are unverified.",
        "Trace its use and confirm the intended service before testing authorization or input validation.",
    ),
    "api_endpoint": (
        "Static request analysis identified an HTTP call site. The target may include unresolved components.",
        "The call site is request evidence; runtime dispatch, server availability, and security impact are separate questions.",
        "Review the method, target, and request fields; verify runtime behavior and server controls within the authorized scope.",
    ),
    "graphql_operation": (
        "A GraphQL operation/field was discovered in the bundle.",
        "Reveals the GraphQL schema surface -- test for authz gaps and introspection.",
        "Enforce field-level authorization and disable introspection in production.",
    ),
    "graphql_document": (
        "An executable GraphQL document was found in the bundle, but no GraphQL transport in this file is shown to send it.",
        "This is a clue to the GraphQL surface, not an attributed operation. Whether, where and by whom it is sent, and the server's authorization, are unverified.",
        "Locate the transport that sends the document (often another chunk) before testing the operation's authorization.",
    ),
    "websocket_url": (
        "A WebSocket endpoint was discovered in the bundle.",
        "Real-time surface -- test origin checks and message authorization.",
        "Validate Origin and authorize every message server-side.",
    ),
    "client_route": _ROUTE_INVENTORY_EXPLAIN,
    "current_document_navigation": (
        "The code navigates to the current document's unmodified URL, such as a framebusting operation.",
        "The navigation flow is retained as information. This evidence does not establish an attacker-selected destination or injection vulnerability.",
        "Review framing and navigation requirements; no XSS remediation follows from this flow alone.",
    ),
    "request_site_candidate": (
        "Request-shaped syntax was retained because the called implementation could not be established.",
        "This candidate does not prove a native request, runtime dispatch, or a live endpoint. Conditional projections also depend on the declared decoder and table state.",
        "Resolve the implementation and dynamic inputs before constructing a replay or assessing server behavior.",
    ),
    "source_map_reference": (
        "A source-map reference appears in the source.",
        "The reference does not establish that the map is available or that it discloses original source.",
        "Check the map's availability and contents within the authorized scope before assessing disclosure.",
    ),
    "source_name_reference": (
        "A sourceURL directive gives generated code a debugger-facing name.",
        "A source name is not proof of an accessible resource or disclosed source code.",
        "Use it to orient source review; validate any resource claim separately.",
    ),
    "module_reference": (
        "The bundle references a module or chunk.",
        "A module reference does not define a client route or establish a server endpoint or runtime load.",
        "Inspect the module and routing configuration before inferring navigation or request behavior.",
    ),
    "hidden_endpoint": (
        "A path-shaped string matched a diagnostic or reconnaissance pattern.",
        "This is a location clue; debug behavior, access controls, and availability are unverified.",
        "Trace the string's use and verify the service before classifying it as an exposed debug endpoint.",
    ),
}

# Coarser fallback by category name (finding.category.value).
_CATEGORY_EXPLAIN: dict[str, tuple[str, str, str]] = {
    "sink": (
        "Dynamic data flows into a potentially dangerous browser sink.",
        "Depending on the source, this can lead to XSS or client-side code execution.",
        "Sanitize/encode the data for its sink context before use.",
    ),
    "upload": (
        "A client-side file-upload control/validation surface was found.",
        "Client checks are bypassable -- server-side validation is what matters.",
        "Enforce type/size/content validation server-side.",
    ),
    "secret": (
        "A value matched a credential pattern in client code.",
        "If it is a valid private credential, client delivery may expose it. Validity and privileges have not been checked.",
        "Identify its purpose and owner; revoke or rotate it if private credential exposure is confirmed.",
    ),
    "config": (
        "An intentionally client-visible provider identifier or configuration value was found.",
        "It is not an authenticator alone, but can guide recon or be abused when provider restrictions are weak.",
        "Verify ownership, allowed origins, quotas, and provider restrictions; do not rotate it as a secret by default.",
    ),
    "endpoint": (
        "A location, route, or request-related value was discovered in the bundle.",
        "Use the evidence kind to distinguish a string clue, a route definition, and a request site. Availability and security impact are unverified.",
        "Trace the value's use before assessing the corresponding service.",
    ),
    "route": (
        "A client-side route was discovered.",
        "Maps the app's navigable surface (incl. possibly privileged views).",
        "Ensure sensitive routes are gated by server-side authz, not just hidden.",
    ),
    "flag": (
        "A feature flag / gating check was found in client code.",
        "Client-side flags can be flipped by the user to reveal hidden/privileged behavior.",
        "Enforce the gated capability server-side, not only via the flag.",
    ),
    "debug": (
        "Debug/diagnostic code was left in the shipped bundle.",
        "May leak internal state or logic and signals unfinished hardening.",
        "Strip debug logging/statements from production builds.",
    ),
    "domain": (
        "An external domain/host reference was found.",
        "Maps third-party/data-flow surface and possible SSRF/exfil destinations.",
        "Confirm the domain is expected and trusted.",
    ),
}

_GENERIC = (
    "This pattern was flagged by a detection rule.",
    "Review in context to judge exploitability.",
    "Validate and, if confirmed, remediate at the server or sanitize the input.",
)

# Friendly labels for taint source kinds.
_SOURCE_LABEL = {
    "filereader": "Uploaded file (FileReader)",
    "ajax_response": "Server response (AJAX/fetch)",
    "server_response": "Server response",
    "dom_input": "DOM input field",
    "location": "URL / location",
    "url": "URL / location",
    "postmessage": "postMessage data",
    "storage": "localStorage / cookie",
    "cookie": "Cookie (document.cookie)",
    "referrer": "Referrer URL (document.referrer)",
    "window_name": "Window name (window.name)",
    "history_state": "History state (history.state)",
}

BUILTIN_EXPLANATION_IDS = frozenset(_EXPLAIN)
BUILTIN_FLOW_SOURCE_KINDS = frozenset(_SOURCE_LABEL)


def explain_finding(finding: Finding) -> dict[str, str]:
    """Return {why, impact, fix} plain-language risk explanation for a finding."""
    try:
        vt = getattr(finding, "value_type", "") or ""
        cat = getattr(getattr(finding, "category", None), "value", "") or ""
        # A taint_flow is not always DOM-XSS -- when the sink is eval()/new Function()/string timer,
        # it is code injection, so reuse the code-execution explanation (a DOM/DOMPurify fix would be
        # nonsensical there).
        if vt == "taint_flow":
            if finding.metadata.get("navigation_target") == "current_document_url":
                vt = "current_document_navigation"
            sink = str((getattr(finding, "metadata", {}) or {}).get("sink", "")).lower()
            if vt == "current_document_navigation":
                pass
            elif any(k in sink for k in ("eval", "function", "settimeout", "setinterval", "execscript")):
                vt = "code_eval_sink"
            elif sink.startswith("location.") or sink in ("location=", "window.open()"):
                vt = "open_redirect"
        if finding.meaning.kind == "module_reference":
            vt = "module_reference"
        elif vt in {"route_path", "chunk_route"}:
            vt = "api_path"
        if is_route_inventory_finding(finding) and finding.meaning.kind != "module_reference":
            why, impact, fix = _ROUTE_INVENTORY_EXPLAIN
        else:
            why, impact, fix = _EXPLAIN.get(vt) or _CATEGORY_EXPLAIN.get(cat) or _GENERIC
        return {"why": why, "impact": impact, "fix": fix}
    except Exception:
        return {"why": _GENERIC[0], "impact": _GENERIC[1], "fix": _GENERIC[2]}


def explanation_key(finding: Finding) -> str | None:
    """Return the built-in localization descriptor key without changing the legacy English API."""
    try:
        if "custom_rule" in (getattr(finding, "tags", None) or []):
            return None
        value_type = getattr(finding, "value_type", "") or ""
        if value_type == "taint_flow":
            if finding.metadata.get("navigation_target") == "current_document_url":
                return "finding.explanation.current_document_navigation"
            sink = str((getattr(finding, "metadata", {}) or {}).get("sink", "")).lower()
            if any(
                token in sink
                for token in ("eval", "function", "settimeout", "setinterval", "execscript")
            ):
                value_type = "code_eval_sink"
            elif sink.startswith("location.") or sink in {"location=", "window.open()"}:
                value_type = "open_redirect"
        if finding.meaning.kind == "module_reference":
            value_type = "module_reference"
        elif value_type in {"route_path", "chunk_route"}:
            value_type = "api_path"
        elif is_route_inventory_finding(finding):
            value_type = "client_route"
        if value_type in _EXPLAIN:
            return f"finding.explanation.{value_type}"
    except Exception:
        pass
    # Unknown/custom rules deliberately keep the legacy raw copy.
    return None


def explanation_params(finding: Finding) -> dict[str, Any]:
    """Return safe named parameters for the explanation descriptor (currently parameter-free)."""
    del finding
    return {}


def flow_steps(finding: Finding) -> list[dict[str, Any]]:
    """Structured SOURCE -> value -> SINK steps for a taint_flow finding (else [])."""
    try:
        if getattr(finding, "value_type", "") != "taint_flow":
            return []
        m = getattr(finding, "metadata", {}) or {}
        src_kind = str(m.get("source_kind", "") or "")
        src_label = _SOURCE_LABEL.get(src_kind, src_kind.replace("_", " ") or "source")
        sink = str(m.get("sink", "") or "sink")
        sink_attr = str(m.get("sink_attr", "") or "")
        if sink_attr:
            sink = f"{sink} (attr '{sink_attr}')"
        value = str(m.get("sink_source", "") or "")
        source_step: dict[str, Any] = {
            "kind": "source",
            "label": src_label,
            "line": m.get("source_line"),
        }
        if src_kind in _SOURCE_LABEL:
            source_step["label_key"] = f"flow.source.{src_kind}"
        steps: list[dict[str, Any]] = [source_step]
        if value:
            steps.append({"kind": "value", "label": value, "line": None})
        steps.append({"kind": "sink", "label": sink, "line": m.get("sink_line")})
        return steps
    except Exception:
        return []


def _iter_tokens(finding: Finding) -> list[str]:
    """Tokens worth highlighting inside the snippet (tainted value, matched text, value)."""
    out: list[str] = []
    try:
        m = getattr(finding, "metadata", {}) or {}
        for t in (m.get("sink_source"), m.get("matched_text"),
                  getattr(finding, "extracted_value", "")):
            t = (t or "").strip()
            # skip empties and huge/whole-line tokens (they would highlight everything)
            if t and 1 < len(t) <= 80 and t not in out:
                out.append(t)
    except Exception:
        pass
    # longest first so a shorter token can't pre-consume part of a longer one
    return sorted(out, key=len, reverse=True)


def highlight_snippet(finding: Finding) -> str:
    """Render the evidence snippet as safe HTML: real line numbers, offending line(s) marked, and
    matched token(s) wrapped in <mark>. Returns '' when there is no snippet."""
    try:
        ev = getattr(finding, "evidence", None)
        snippet = getattr(ev, "snippet", "") if ev else ""
        if not snippet:
            return ""
        lines = snippet.split("\n")
        start, _ = getattr(ev, "snippet_lines", (0, 0)) or (0, 0)
        if not start or start < 1:
            start = getattr(ev, "line", 1) or 1
        tokens = _iter_tokens(finding)
        width = len(str(start + len(lines) - 1))
        rows: list[str] = []
        for i, raw in enumerate(lines):
            n = start + i
            esc = _html.escape(raw)
            hit = False
            applied: list[str] = []
            for tok in tokens:
                etok = _html.escape(tok)
                if not etok or etok not in esc:
                    continue
                # tokens are sorted longest-first; skip one already inside a longer highlighted
                # token (e.g. the secret value inside its matched_text) to avoid nested <mark>.
                if any(etok in a for a in applied):
                    continue
                esc = esc.replace(etok, f"<mark>{etok}</mark>")
                applied.append(etok)
                hit = True
            offset = getattr(ev, "snippet_column_offset", 0)
            if not hit and offset and ev is not None and n == ev.line:
                # The leading ellipsis occupies one display column, but no source column.
                prefix = int(raw.startswith("…"))
                relative = ev.column - offset
                if 0 <= relative <= 1000 and getattr(ev, "snippet_column_utf16", False):
                    units = raw[prefix:].encode("utf-16-le", "surrogatepass")
                    relative = len(units[:2 * relative].decode("utf-16-le", "surrogatepass"))
                pos = relative + prefix
                if 0 <= pos < len(raw):
                    end = pos + 1
                    while end < len(raw) and (raw[end].isalnum() or raw[end] in "_$"):
                        end += 1
                    esc = (_html.escape(raw[:pos]) + "<mark>" + _html.escape(raw[pos:end])
                           + "</mark>" + _html.escape(raw[end:]))
                    hit = True
            cls = "cl hl" if hit else "cl"
            gutter = str(n).rjust(width)
            rows.append(
                f'<span class="{cls}"><span class="ln">{gutter}</span>'
                f'<span class="src">{esc or " "}</span></span>'
            )
        return "\n".join(rows)
    except Exception:
        # never break report rendering over a snippet
        try:
            return f'<span class="cl"><span class="src">{_html.escape(snippet)}</span></span>'
        except Exception:
            return ""
