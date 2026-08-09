"""enh2: dormant / hidden endpoint detection.

An endpoint declared in the JS bundle but never called during the headless crawl is
AJAX-reachable bypass surface. Purely additive (tags + raises severity of sensitive hidden
paths), FP-safe (no-op without an observation baseline; endpoints on uncontacted hosts are
left alone), and idempotent.
"""

from bundleInspector.config import Config
from bundleInspector.correlator.dormant import (
    annotate_dormant_endpoints,
    build_observed_index,
)
from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.engine import RuleEngine
from bundleInspector.storage.models import Category, Severity


def _endpoints(source: str):
    result = parse_js(source)
    assert result.success
    ir = build_ir(result.ast, "f.js", "h")
    ctx = AnalysisContext(file_url="f.js", file_hash="h", source_content=source)
    engine = RuleEngine(Config().rules)
    engine.register_defaults()
    return [f for f in engine.analyze(ir, ctx) if f.category == Category.ENDPOINT]


def _by_value(findings):
    return {f.extracted_value: f for f in findings}


def _dormant(f) -> bool:
    return "dormant_endpoint" in f.tags and f.metadata.get("dormant") is True


# --------------------------------------------------------------------------- build_observed_index


def test_index_accepts_strings_and_tuples():
    idx = build_observed_index(
        [
            ("GET", "https://api.x.com/a/1"),
            "https://api.x.com/b",
            ("POST", "/c/2"),
        ]
    )
    assert idx["hosts"] == {"https://api.x.com:443"}
    assert "/a/{id}" in idx["rel_paths"]
    assert "/b" in idx["rel_paths"]
    assert ("https://api.x.com:443", "/a/{id}") in idx["host_paths"]
    # relative observation has no host
    assert "/c/{id}" in idx["rel_paths"]


def test_index_normalizes_ids_uuid_hex():
    idx = build_observed_index(
        [
            "https://h/u/550e8400-e29b-41d4-a716-446655440000",
            "https://h/o/deadbeefdeadbeefdeadbeef01",
            "https://h/n/12345",
        ]
    )
    assert ("https://h:443", "/u/{id}") in idx["host_paths"]
    assert ("https://h:443", "/o/{id}") in idx["host_paths"]
    assert ("https://h:443", "/n/{id}") in idx["host_paths"]


# --------------------------------------------------------------------------- core dormancy


def test_relative_declared_not_called_is_dormant():
    fs = _endpoints('fetch("/api/v1/users"); fetch("/api/v1/admin/purge");')
    observed = {("GET", "https://app/api/v1/users")}
    n = annotate_dormant_endpoints(fs, observed, Config().rules)
    m = _by_value(fs)
    assert not _dormant(m["/api/v1/users"])  # was called
    assert m["/api/v1/users"].metadata.get("observed_at_runtime") is True
    assert _dormant(m["/api/v1/admin/purge"])  # never called
    assert m["/api/v1/admin/purge"].metadata.get("observed_at_runtime") is False
    assert n == 1


def test_id_normalized_call_is_not_dormant():
    fs = _endpoints('axios.get("/api/v1/orders/42");')
    observed = {("GET", "https://app/api/v1/orders/99")}  # different id, same route
    annotate_dormant_endpoints(fs, observed, Config().rules)
    assert not _dormant(_by_value(fs)["/api/v1/orders/42"])


def test_absolute_endpoint_on_observed_host():
    fs = _endpoints('fetch("https://api.acme.com/reports"); fetch("https://api.acme.com/health");')
    observed = {("GET", "https://api.acme.com/health")}
    annotate_dormant_endpoints(fs, observed, Config().rules)
    m = _by_value(fs)
    assert _dormant(m["https://api.acme.com/reports"])  # host contacted, path not
    assert not _dormant(m["https://api.acme.com/health"])  # exercised


def test_absolute_endpoint_on_uncontacted_host_is_not_flagged():
    # No baseline for third-party.example -> must NOT be flagged as hidden.
    fs = _endpoints('fetch("https://third-party.example/internal/secret"); fetch("/api/x");')
    observed = {("GET", "https://app.local/api/x")}
    annotate_dormant_endpoints(fs, observed, Config().rules)
    assert not _dormant(_by_value(fs)["https://third-party.example/internal/secret"])


def test_no_baseline_is_noop():
    fs = _endpoints('fetch("/api/v1/admin/purge");')
    assert annotate_dormant_endpoints(fs, set(), Config().rules) == 0
    assert not _dormant(_by_value(fs)["/api/v1/admin/purge"])
    assert "observed_at_runtime" not in _by_value(fs)["/api/v1/admin/purge"].metadata


# --------------------------------------------------------------------------- severity + additivity


def test_sensitive_dormant_bumped_to_medium():
    fs = _endpoints('fetch("/internal/admin/console"); fetch("/api/loaded");')
    observed = {("GET", "https://app/api/loaded")}
    annotate_dormant_endpoints(fs, observed, Config().rules)
    hidden = _by_value(fs)["/internal/admin/console"]
    assert _dormant(hidden)
    assert hidden.metadata.get("dormant_sensitive") is True
    assert hidden.severity == Severity.MEDIUM


def test_non_sensitive_dormant_keeps_severity_but_tagged():
    fs = _endpoints('fetch("/api/v1/widgets"); fetch("/api/loaded");')
    observed = {("GET", "https://app/api/loaded")}
    before = _by_value(fs)["/api/v1/widgets"].severity
    annotate_dormant_endpoints(fs, observed, Config().rules)
    w = _by_value(fs)["/api/v1/widgets"]
    assert _dormant(w)
    assert w.severity == before  # not sensitive -> severity unchanged
    assert w.metadata.get("dormant_sensitive") is None


def test_severity_never_lowered_for_sensitive_dormant():
    # Simulate an already-HIGH finding (e.g. enh1-gated) that is also dormant+sensitive.
    fs = _endpoints('fetch("/internal/admin/purge");')
    f = _by_value(fs)["/internal/admin/purge"]
    f.severity = Severity.HIGH
    annotate_dormant_endpoints(fs, {("GET", "https://app/internal/admin/other")}, Config().rules)
    assert f.severity == Severity.HIGH  # bump target MEDIUM must not lower HIGH


def test_idempotent_no_double_tag():
    fs = _endpoints('fetch("/api/v1/admin/purge");')
    obs = {("GET", "https://app/api/other")}
    annotate_dormant_endpoints(fs, obs, Config().rules)
    annotate_dormant_endpoints(fs, obs, Config().rules)
    f = _by_value(fs)["/api/v1/admin/purge"]
    assert f.tags.count("dormant_endpoint") == 1


def test_config_disable_is_noop():
    cfg = Config()
    cfg.rules.dormant_endpoint_detection_enabled = False
    fs = _endpoints('fetch("/api/v1/admin/purge");')
    assert annotate_dormant_endpoints(fs, {("GET", "https://app/api/x")}, cfg.rules) == 0
    assert not _dormant(_by_value(fs)["/api/v1/admin/purge"])


def test_additive_never_drops_findings():
    fs = _endpoints('fetch("/api/a"); fetch("/api/b"); fetch("/api/c");')
    before = {f.extracted_value for f in fs}
    annotate_dormant_endpoints(fs, {("GET", "https://app/api/a")}, Config().rules)
    after = {f.extracted_value for f in fs}
    assert before == after


def test_whole_segment_template_endpoint_not_falsely_dormant():
    """A declared `/x/${id}` endpoint exercised by a concrete observed `/x/42` must NOT be tagged
    dormant -- the template collapses to a single `{id}` segment (not slash-split), so declared and
    observed normalize identically."""
    from bundleInspector.storage.models import Confidence, Evidence, Finding

    f = Finding(
        rule_id="endpoint-detector",
        category=Category.ENDPOINT,
        severity=Severity.LOW,
        confidence=Confidence.MEDIUM,
        title="t",
        evidence=Evidence(file_url="f.js", file_hash="h", line=1),
        extracted_value="/users/${id}",
        value_type="api_path",
    )
    annotate_dormant_endpoints(
        [f],
        [("GET", "https://app.example.com/users/42")],
        Config().rules,
        primary_hosts={"app.example.com"},
    )
    assert not _dormant(f)


def test_complete_empty_runtime_baseline_marks_relative_endpoint_dormant() -> None:
    findings = _endpoints('fetch("/api/admin");')

    assert (
        annotate_dormant_endpoints(
            findings,
            set(),
            Config().rules,
            primary_hosts={"https://example.com"},
            baseline_complete=True,
        )
        == 1
    )
    assert _dormant(_by_value(findings)["/api/admin"])


def test_empty_and_unrelated_complete_baselines_have_same_relative_absence_result() -> None:
    empty = _endpoints('fetch("/api/admin");')
    unrelated = _endpoints('fetch("/api/admin");')

    empty_count = annotate_dormant_endpoints(
        empty,
        set(),
        Config().rules,
        primary_hosts={"https://example.com"},
        baseline_complete=True,
    )
    unrelated_count = annotate_dormant_endpoints(
        unrelated,
        {("GET", "https://example.com/health")},
        Config().rules,
        primary_hosts={"https://example.com"},
        baseline_complete=True,
    )

    assert empty_count == unrelated_count == 1
    assert _dormant(_by_value(empty)["/api/admin"])
    assert _dormant(_by_value(unrelated)["/api/admin"])


def test_partial_empty_runtime_baseline_never_proves_relative_absence() -> None:
    findings = _endpoints('fetch("/api/admin");')

    assert (
        annotate_dormant_endpoints(
            findings,
            set(),
            Config().rules,
            primary_hosts={"https://example.com"},
            baseline_complete=False,
        )
        == 0
    )
    assert not _dormant(_by_value(findings)["/api/admin"])


def test_absolute_origin_matching_normalizes_default_port_idna_ipv6_and_userinfo() -> None:
    findings = _endpoints(
        'fetch("https://example.com:443/api/default-port");'
        'fetch("https://xn--bcher-kva.example/api/idna");'
        'fetch("https://[2001:db8::1]:443/api/ipv6");'
        'fetch("https://user:password@example.net/api/userinfo");'
    )
    observed = {
        ("GET", "https://example.com/api/default-port"),
        ("GET", "https://b\u00fccher.example:443/api/idna"),
        ("GET", "https://[2001:db8::1]/api/ipv6"),
        ("GET", "https://example.net:443/api/userinfo"),
    }

    annotate_dormant_endpoints(findings, observed, Config().rules)

    assert all(not _dormant(finding) for finding in findings)


def test_relative_origin_matching_is_scheme_and_effective_port_aware() -> None:
    findings = _endpoints('fetch("/api/live");')

    annotate_dormant_endpoints(
        findings,
        {("GET", "http://example.com/api/live")},
        Config().rules,
        primary_hosts={"https://example.com:443"},
        baseline_complete=True,
    )

    assert _dormant(_by_value(findings)["/api/live"])


def test_relative_dormancy_is_scoped_to_finding_asset_origin_across_seeds() -> None:
    finding = _by_value(_endpoints('fetch("/api/live");'))["/api/live"]
    finding.evidence.file_url = "https://b.example/assets/app.js"

    annotate_dormant_endpoints(
        [finding],
        {("GET", "https://a.example/api/live")},
        Config().rules,
        primary_hosts={"https://a.example", "https://b.example"},
        baseline_complete=True,
    )

    assert _dormant(finding)


def test_relative_dormancy_prefers_page_load_context_over_cdn_asset_origin() -> None:
    finding = _by_value(_endpoints('fetch("/api/live");'))["/api/live"]
    finding.evidence.file_url = "https://cdn.example/assets/app.js"
    finding.metadata["load_context"] = "https://app.example/dashboard"

    annotate_dormant_endpoints(
        [finding],
        {("GET", "https://app.example/api/live")},
        Config().rules,
        primary_hosts={"https://app.example", "https://cdn.example"},
        baseline_complete=True,
    )

    assert not _dormant(finding)
    assert finding.metadata["observed_at_runtime"] is True


def test_relative_dormancy_with_ambiguous_missing_provenance_is_conservative() -> None:
    finding = _by_value(_endpoints('fetch("/api/live");'))["/api/live"]
    finding.evidence.file_url = "bundle.js"

    annotate_dormant_endpoints(
        [finding],
        {("GET", "https://a.example/health")},
        Config().rules,
        primary_hosts={"https://a.example", "https://b.example"},
        baseline_complete=True,
    )

    assert not _dormant(finding)
