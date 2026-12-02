"""
Attack-chain view: unify the three related XSS signals into one coherent chain per sink.

A DOM/stored-XSS finding is spread across three producers:
- a SINK indicator (`dom_html_sink` / `dom_attr_sink` / `dom_attr_injection` / `code_eval_sink`),
- a CONFIRMED dataflow finding (`taint_flow`) with the reconstructed source->...->sink path,
- an upload->sink TAINT correlation edge.

This module groups them into `chains` so a reviewer sees the whole path at once -- a CONFIRMED
chain (backed by a proven def-use flow) or a CANDIDATE chain (name-heuristic correlation only).
It is a pure presentation layer over an existing Report; it never changes detection.
"""

from __future__ import annotations

from typing import Any

from bundleInspector.core.finding_semantics import is_replayable_http_finding

_SINK_INDICATOR_TYPES = {"dom_html_sink", "dom_attr_sink", "dom_attr_injection", "code_eval_sink"}
_SEV_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def _file(f: Any) -> str:
    ev = getattr(f, "evidence", None)
    return (getattr(ev, "file_url", "") or "") if ev else ""


def _line(f: Any) -> int:
    ev = getattr(f, "evidence", None)
    return (getattr(ev, "line", 0) or 0) if ev else 0


def _file_hash(f: Any) -> str:
    ev = getattr(f, "evidence", None)
    return (getattr(ev, "file_hash", "") or "") if ev else ""


def _cat(f: Any) -> str:
    c = getattr(f, "category", None)
    return getattr(c, "value", "") if c is not None else ""


def _vendor_of(url: str) -> Any:
    try:
        from bundleInspector.core.vendor import classify_vendor_file
        return classify_vendor_file(url)
    except Exception:
        return None


def build_chains(report: Any, first_party_only: bool = False) -> list[dict]:
    """Group a Report's findings/correlations into attack chains (confirmed first).
    Each chain is tagged with `third_party` (the library name, or None); when first_party_only
    is set, chains in third-party library files are omitted (they are noise, not app vulns)."""
    findings = list(getattr(report, "findings", []) or [])
    correlations = list(getattr(report, "correlations", []) or [])
    by_id = {getattr(f, "id", None): f for f in findings}
    by_asset: dict[tuple[str, str], list[Any]] = {}
    for f in findings:
        by_asset.setdefault((_file(f), _file_hash(f)), []).append(f)

    chains: list[dict] = []
    confirmed_sinks: set[tuple[str, str, int]] = set()

    # --- CONFIRMED chains: one per taint_flow finding ---
    for finding_index, f in enumerate(findings):
        if getattr(f, "value_type", "") != "taint_flow":
            continue
        md = getattr(f, "metadata", None) or {}
        fu = _file(f)
        file_hash = _file_hash(f)
        sink_line = md.get("sink_line") or _line(f)
        confirmed_sinks.add((fu, file_hash, sink_line))
        siblings = by_asset.get((fu, file_hash), [])
        indicators = sorted(
            (
                s
                for s in siblings
                if getattr(s, "value_type", "") in _SINK_INDICATOR_TYPES
                and _line(s) == sink_line
            ),
            key=lambda s: (
                getattr(s, "value_type", ""),
                getattr(s, "extracted_value", ""),
                getattr(s, "id", ""),
            ),
        )
        indicator = indicators[0] if indicators else None
        uploads = sorted(
            (
                getattr(s, "value_type", ""),
                getattr(s, "extracted_value", ""),
                _line(s),
            )
            for s in siblings
            if _cat(s) == "upload"
        )
        endpoints = sorted(
            getattr(s, "extracted_value", "")
            for s in siblings
            if is_replayable_http_finding(s)
        )
        chains.append({
            "kind": "confirmed",  # Legacy wire value: static data flow only.
            **({"finding_index": finding_index} if "flow_locations" in md else {}),
            "proof_scope": "static_dataflow",
            "execution": "unverified",
            "security_impact": "unverified",
            "meaning": f.meaning.model_dump(mode="json"),
            "file": fu,
            "file_hash": file_hash,
            "third_party": _vendor_of(fu),
            "severity": getattr(getattr(f, "severity", None), "value", "medium"),
            "confidence": getattr(getattr(f, "confidence", None), "value", "medium"),
            "source_kind": md.get("source_kind", ""),
            "source_line": md.get("source_line", 0),
            "sink": md.get("sink", ""),
            "sink_line": sink_line,
            "sink_attr": md.get("sink_attr", ""),
            "sink_source": md.get("sink_source", ""),
            "flow_path": list(md.get("flow_path", []) or []),
            "indicator": getattr(indicator, "value_type", None) if indicator else None,
            "uploads": uploads,
            "endpoints": endpoints,
        })

    # --- CANDIDATE chains: TAINT correlations not covered by a confirmed flow ---
    for c in correlations:
        et = getattr(getattr(c, "edge_type", None), "value", None)
        if et != "taint":
            continue
        src = by_id.get(getattr(c, "source_finding_id", None))
        tgt = by_id.get(getattr(c, "target_finding_id", None))
        if src is None or tgt is None:
            continue
        sink_f = tgt if _cat(tgt) == "sink" else (src if _cat(src) == "sink" else None)
        if sink_f is None:
            continue
        # the non-sink side of the edge -- an UPLOAD finding OR an upload/file ENDPOINT (don't
        # assume 'upload'; label it by its real category so an endpoint source is not dropped).
        src_f = src if sink_f is tgt else tgt
        fu, file_hash, sl = _file(sink_f), _file_hash(sink_f), _line(sink_f)
        if (fu, file_hash, sl) in confirmed_sinks:
            continue  # a proven flow already covers this sink
        chains.append({
            "kind": "candidate",
            "proof_scope": "heuristic_correlation",
            "execution": "unverified",
            "security_impact": "unverified",
            "file": fu,
            "file_hash": file_hash,
            "third_party": _vendor_of(fu),
            "severity": getattr(getattr(sink_f, "severity", None), "value", "medium"),
            "confidence": "medium",
            "sink": getattr(sink_f, "value_type", ""),
            "sink_line": sl,
            "sink_source": (getattr(sink_f, "metadata", None) or {}).get("sink_source", ""),
            "source_cat": _cat(src_f) or "source",
            "upload": getattr(src_f, "extracted_value", "") if src_f else "",
            "upload_line": _line(src_f) if src_f else 0,
            "reasoning": getattr(c, "reasoning", ""),
        })

    if first_party_only:
        chains = [c for c in chains if not c.get("third_party")]
    # confirmed first; within that, first-party before third-party library files; then severity.
    chains.sort(key=lambda ch: (0 if ch["kind"] == "confirmed" else 1,
                                1 if ch.get("third_party") else 0,
                                _SEV_RANK.get(ch["severity"], 5), ch["file"],
                                ch["file_hash"], ch["sink_line"], ch.get("sink", ""),
                                ch.get("source_line", 0), ch.get("upload_line", 0),
                                ch.get("upload", "")))
    return chains


def _short_ep(ep: Any) -> str:
    """Trim an endpoint to its last path segment (drop `${...}/` prefixes) for a compact list."""
    s = str(ep).strip()
    return s.rsplit("/", 1)[-1] if "/" in s else s


def _row(label: str, value: str) -> str:
    """One aligned detail row inside a chain block."""
    return f"        {label:<9} {value}"


def _recorded_source_file(chain: dict, report: Any) -> str:
    """File a chain's recorded source lies in when that is not the sink file (a flow linked
    across two ES modules); empty for a single-file flow or without the chain's report."""
    index = chain.get("finding_index")
    findings = getattr(report, "findings", None)
    if type(index) is not int or findings is None or not 0 <= index < len(findings):
        return ""
    finding = findings[index]
    if (
        getattr(finding, "value_type", "") != "taint_flow"
        or (_file(finding), _file_hash(finding)) != (chain["file"], chain["file_hash"])
    ):
        return ""
    anchors = (getattr(finding, "metadata", None) or {}).get("flow_locations")
    source = anchors.get("source") if isinstance(anchors, dict) else None
    if not isinstance(source, dict):
        return ""
    url, digest = source.get("file_url"), source.get("file_hash")
    if not isinstance(url, str) or not url or (url, digest) == (chain["file"], chain["file_hash"]):
        return ""
    return url


def render_chains(chains: list[dict], report: Any = None) -> str:
    """Render chains as plain text (no rich markup -- print with markup=False).

    With the `report` the chains were built from, a flow whose recorded source lies in another
    file than its sink names that file next to the source line.
    """
    if not chains:
        return ""
    confirmed = sum(1 for c in chains if c["kind"] == "confirmed")
    candidate = len(chains) - confirmed
    bar = "═" * 72
    out: list[str] = [
        "", bar,
        f"  SOURCE-TO-SINK CHAINS  —  {confirmed} static flow · {candidate} candidate", bar,
        "  ● static source→sink dataflow   "
        "○ candidate (name-heuristic, verify manually)",
        "  Runtime execution and exploitability are unverified.",
    ]
    for i, c in enumerate(chains, 1):
        fn = (c["file"].rsplit("/", 1)[-1] or c["file"])[:60]
        vendor = f"   [3p:{c['third_party']} · likely library noise]" if c.get("third_party") else ""
        out.append("")
        if c["kind"] == "confirmed":
            attr = f" ['{c['sink_attr']}' attr]" if c["sink_attr"] else ""
            sink_desc = f"{c['sink']}{attr}"
            out.append(f"  ● [{i}] STATIC FLOW  {sink_desc}"
                       f"   —   {c['severity'].upper()} / {c['confidence']}{vendor}")
            out.append(_row("file", fn))
            source_file = _recorded_source_file(c, report)
            origin = (
                f" in {(source_file.rsplit('/', 1)[-1] or source_file)[:60]}" if source_file else ""
            )
            out.append(_row("source", f"{c['source_kind']} @L{c['source_line']}{origin}"))
            out.append(_row("sink", f"{sink_desc} @L{c['sink_line']}"
                                    f"   ←  tainted value: {c['sink_source']}"))
            out.append(_row("flow", f"{c['source_kind']} @L{c['source_line']}{origin}  →  "
                                    f"`{c['sink_source']}`  →  {c['sink']} @L{c['sink_line']}"))
            if c["indicator"]:
                out.append(_row("indicator", f"{c['indicator']} flagged at the same sink"))
            if c["uploads"]:
                # a same-file upload surface (co-occurrence, not part of the proven flow) -- the
                # vector is whatever this chain's actual sink is, not a hard-coded <img src>.
                vt = c["uploads"][0][0]
                val = c["uploads"][0][1]
                at = ", ".join(f"@L{ln}" for _, _, ln in c["uploads"])
                out.append(_row("upload", f"{vt} `{val}` {at}  (same file; link to this flow unverified)"))
            if c["endpoints"]:
                eps = ", ".join(_short_ep(e) for e in c["endpoints"][:3])
                extra = "" if len(c["endpoints"]) <= 3 else f"  (+{len(c['endpoints']) - 3} more)"
                out.append(_row("requests", f"{eps}{extra}  (same file; link to this flow unverified)"))
        else:
            out.append(f"  ○ [{i}] CANDIDATE  name-heuristic, UNCONFIRMED"
                       f"   —   {c['severity'].upper()}{vendor}")
            out.append(_row("file", fn))
            out.append(_row("link", f"{c.get('source_cat', 'source')} `{c['upload']}` "
                                    f"@L{c['upload_line']}  ↔  {c['sink']} @L{c['sink_line']}"
                                    f"   (value: {c['sink_source']})"))
            out.append(_row("note", "dataflow not proven — verify manually"))
    out.append("")
    return "\n".join(out)
