"""Non-destructive false-positive annotation (presentation layer).

Runs AFTER detection -- never inside ``RuleEngine.analyze``, so the detection-invariance gate stays
byte-identical -- and NEVER drops a finding. It only sets ``metadata['likely_fp'] = True`` plus a
``metadata['fp_reason']`` so the console and HTML report can demote (or optionally hide) high-noise
findings while detection recall is completely unchanged. A CONFIRMED source->sink taint flow is
never marked.

Rules:
  A) a hardcoded-"secret" inside a third-party library file (jquery/swiper/jsencrypt/...) -- almost
     always a regex/CSS/alphabet string in framework code, not an app credential.
  C) a `-----BEGIN ... PRIVATE KEY-----` marker with NO base64 key body AND no PEM structural
     evidence (END marker / RFC-1421 `Proc-Type:`/`DEK-Info:` headers) in the surrounding snippet --
     PEM parsing/label code, not a leaked key. The structural check is what keeps a genuine
     (esp. ENCRYPTED, multi-line) key -- whose base64 body sits just outside the snippet window --
     from being demoted.
  D) a detector-owned LOW-confidence entropy fallback with the complete, untransformed
     ``entropy-no-context`` contract -- retained in raw inventory but non-actionable by default.
  E) a secret the built-in secret detector identified as a published vendor documentation example
     credential (SEC-01 contract: tag ``documentation_example`` + ``metadata["documentation_example"]
     is True``, e.g. ``AKIAIOSFODNN7EXAMPLE``) -- non-functional by publication, so it is noise for
     first-party review. The detector already demoted it; it stays in every output.
  F) a provider-shaped value the built-in secret detector identified as a placeholder fill (tag
     ``placeholder_credential`` + ``metadata["placeholder_credential"] is True``, e.g.
     ``AKIAXXXXXXXXXXXXXXXX``): its generated part is not random, so -- like (E) -- it cannot be a
     functional provider credential. The detector already demoted it; it stays in every output.
     A ``default_credential`` (exact ``changeme``) is deliberately NOT noise: a default password
     works wherever nobody changed it, so it keeps its (already LOW) effective severity.

Design note: an earlier Rule B demoted insertion sinks (`.append($img)`) whose argument was a
`$`-prefixed jQuery/DOM object. Adversarial verification showed the `$`-prefix is NOT a safe signal
(`$html` can hold a tainted HTML string, and `$item = $('<li>'+data)` parses tainted HTML), and the
variable's provenance is usually outside the ~7-line snippet -- so no snippet heuristic can soundly
distinguish it. Because that could hide a real DOM-XSS and B only demoted marginal LOW-severity
indicators, Rule B was removed (safety over coverage).
"""

from __future__ import annotations

import re

from bundleInspector.storage.models import Category, Finding, Report

try:  # keep import failures from ever breaking report rendering
    from bundleInspector.core.vendor import classify_vendor_file
except Exception:  # pragma: no cover - defensive

    def classify_vendor_file(url: str, content: str | None = None) -> str | None:
        return None


# a substantial base64 run -- the body of a real PEM key sits right after its BEGIN marker.
_B64_BODY = re.compile(r"[A-Za-z0-9+/=]{40,}")
# structural evidence that a REAL PEM key is present even when its base64 body is out of the snippet
# window: an END marker or the RFC-1421 encrypted-key headers.
_PEM_STRUCTURE = re.compile(r"-----END|Proc-Type\s*:|DEK-Info\s*:", re.IGNORECASE)


def annotate_false_positives(report: Report) -> int:
    """Mark likely false positives on ``report.findings`` in place. Returns the count marked.

    Idempotent and defensive: any per-finding error is swallowed so a presentation-layer heuristic
    can never fail a scan."""
    marked = 0
    for f in getattr(report, "findings", []) or []:
        try:
            annotation = _fp_annotation(f)
        except Exception:
            annotation = None
        if annotation:
            reason_code, reason = annotation
            md = f.metadata if isinstance(f.metadata, dict) else {}
            md["likely_fp"] = True
            md.setdefault("fp_reason", reason)
            if reason_code is not None:
                md.setdefault("fp_reason_code", reason_code)
            f.metadata = md
            marked += 1
    return marked


def _vendor_of(f: Finding) -> str | None:
    """The vendor library name for a finding's file, or None (first-party)."""
    md = f.metadata if isinstance(f.metadata, dict) else {}
    tagged = md.get("third_party_file")
    if tagged:
        return str(tagged)
    url = f.evidence.file_url if getattr(f, "evidence", None) else ""
    return classify_vendor_file(url or "")


def _snippet(f: Finding) -> str:
    ev = getattr(f, "evidence", None)
    return (getattr(ev, "snippet", "") if ev else "") or ""


def _fp_annotation(f: Finding) -> tuple[str | None, str] | None:
    """Return a stable reason code and explanation for a likely false positive."""
    md = f.metadata if isinstance(f.metadata, dict) else {}
    if md.get("confirmed"):
        # a proven source->sink dataflow is never demoted, wherever it lives
        return None

    tags = f.tags if isinstance(f.tags, list) else []
    children = md.get("base64_children")
    if (f.rule_id == "secret-detector" and f.value_type == "potential_secret" and "entropy" in tags
            and isinstance(children, dict) and type(children.get("count")) is int and children["count"] > 0):
        return "encoded_document_carrier", "Encoded source document with identified contents"
    # (E) the most specific reason first: a documentation example is noise whichever secret lane
    # (provider pattern, typed slot, generic slot or entropy fallback) reported it.
    if (
        f.rule_id == "secret-detector"
        and f.category == Category.SECRET
        and "documentation_example" in tags
        and md.get("documentation_example") is True
    ):
        return (
            "documentation_example",
            "published vendor documentation example credential (non-functional)",
        )
    # (F) a placeholder fill in a provider-shaped value is non-functional by construction.
    if (
        f.rule_id == "secret-detector"
        and f.category == Category.SECRET
        and "placeholder_credential" in tags
        and md.get("placeholder_credential") is True
    ):
        return (
            "placeholder_credential",
            "provider-shaped placeholder value (filled generated part; non-functional)",
        )

    if (
        f.rule_id == "secret-detector"
        and f.category == Category.SECRET
        and f.value_type == "potential_secret"
        and f.confidence.value == "low"
        and "entropy" in tags
        and (
            "entropy-no-context" in tags and md.get("downgrade_reason") == "no_secret_context"
            or "entropy-context-unverified" in tags
            and md.get("downgrade_reason") == "credential_context_validity_unverified"
        )
        and md.get("confirmed") is not True
        and "static_transform" not in md
        and "encoded-source" not in tags
    ):
        if "entropy-context-unverified" in tags:
            return (
                "credential_role_unverified",
                "credential-shaped source use; validity and sensitivity are unverified",
            )
        return (
            "contextless_entropy",
            "high-entropy string without credential context",
        )

    # (A) a "secret" inside a third-party library file is almost always framework noise
    if f.category == Category.SECRET:
        vendor = _vendor_of(f)
        if vendor:
            return (
                None,
                f"third-party library file ({vendor}) -- library string, not an app credential",
            )

    # (C) a PEM 'BEGIN PRIVATE KEY' marker with neither a base64 body NOR PEM structure nearby ->
    # parsing/label code. The structure guard preserves genuine keys whose body is out of window.
    if f.value_type in ("private_key", "pgp_private_key"):
        snip = _snippet(f)
        if not _B64_BODY.search(snip) and not _PEM_STRUCTURE.search(snip):
            return (
                None,
                "PEM 'BEGIN PRIVATE KEY' marker only -- no base64 body or PEM structure present "
                "(parsing/label code, not a leaked key)",
            )

    return None


def _fp_reason(f: Finding) -> str | None:
    """Return a human-readable reason if the finding is a likely false positive, else None."""
    annotation = _fp_annotation(f)
    return annotation[1] if annotation is not None else None
