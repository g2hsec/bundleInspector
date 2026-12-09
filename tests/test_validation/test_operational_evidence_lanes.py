"""Dedicated operational evidence lanes omitted from the aggregate public-corpus gate."""

from __future__ import annotations

import json
import threading
from collections import Counter, defaultdict
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Any, Literal, cast
from urllib.parse import urlsplit

import pytest

from bundleInspector.cli import _run_local_analysis
from bundleInspector.collector import headless as headless_module
from bundleInspector.collector.headless import HeadlessCollector
from bundleInspector.config import Config, CrawlerConfig
from bundleInspector.core.orchestrator import BundleInspector
from bundleInspector.core.report_finalizer import is_canonical_report
from bundleInspector.core.runtime_observation import runtime_observation_marker
from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.engine import RuleEngine
from bundleInspector.storage.job_repository import JobRepository
from bundleInspector.storage.models import Category, EdgeType, Finding, Report

_LOOPBACK_HOST = "127.0.0.1"
# Random-looking synthetic key ids (fragments): a zero fill such as AKIA0000000000000002 is a
# provider placeholder, which the secret detector demotes and fp_annotate marks as noise (FIX-C2).
_AWS_VENDOR = "AKIA" + "Q7RZ3MW5KX2TPL6V"
_AWS_FIRST_PARTY = "AKIA" + "4HXQ7TZPLM2N8RWK"
_TSX_ENDPOINT = "/api/tsx-modern"

EvidenceMode = Literal["direct", "local", "remote_static", "remote_headless"]


@dataclass(frozen=True)
class _OperationalLane:
    evidence_modes: frozenset[EvidenceMode]
    excluded_reason: str


OPERATIONAL_LANES: Mapping[str, _OperationalLane] = {
    "metadata_propagation": _OperationalLane(
        frozenset({"local", "remote_static"}),
        "the direct per-asset engine does not own report enrichment",
    ),
    "first_party_vendor": _OperationalLane(
        frozenset({"local", "remote_static"}),
        "vendor and effective-triage annotations are report-finalization contracts",
    ),
    "runtime_http_vs_websocket": _OperationalLane(
        frozenset({"remote_headless"}),
        "direct, local, and static remote analysis have no browser runtime baseline",
    ),
    "typescript_language": _OperationalLane(
        frozenset({"direct", "local", "remote_static"}),
        "runtime collection is not needed to select a source grammar",
    ),
    "cross_file_correlation": _OperationalLane(
        frozenset({"local", "remote_static"}),
        "the direct engine analyzes one asset and does not own the correlation graph",
    ),
    "sourcemap_enabled_disabled": _OperationalLane(
        frozenset({"local", "remote_static"}),
        "the direct engine receives source and does not collect or resolve source maps",
    ),
    "headless_runtime_collection": _OperationalLane(
        frozenset({"remote_headless"}),
        "browser collection is not a direct, local, or static-remote capability",
    ),
}


class _LoopbackFixture:
    """Bounded loopback HTTP origin, scanned through the unmodified production network path."""

    def __init__(self, assets: Mapping[str, str], *, reverse_scripts: bool = False) -> None:
        ordered_paths = list(assets)
        if reverse_scripts:
            ordered_paths.reverse()
        self.assets = {
            self._normalize_path(path): body.encode("utf-8")
            for path, body in assets.items()
        }
        self.index_body = (
            "<!doctype html><html><head>"
            + "".join(f'<script src="{path}"></script>' for path in ordered_paths)
            + "</head><body></body></html>"
        ).encode("utf-8")
        self.manifest_body = json.dumps(
            {"files": ordered_paths},
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        self.requests: Counter[str] = Counter()
        self._lock = threading.Lock()
        self._server = ThreadingHTTPServer((_LOOPBACK_HOST, 0), self._handler())
        self._server.daemon_threads = True
        self._thread = threading.Thread(
            target=self._server.serve_forever,
            name="operational-evidence-loopback",
            daemon=True,
        )

    @staticmethod
    def _normalize_path(path: str) -> str:
        return path if path.startswith("/") else f"/{path}"

    @property
    def port(self) -> int:
        return int(self._server.server_address[1])

    @property
    def seed_url(self) -> str:
        return f"http://{_LOOPBACK_HOST}:{self.port}/index.html"

    def _handler(self) -> type[BaseHTTPRequestHandler]:
        fixture = self

        class _Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def _handle_get(self) -> None:
                path = urlsplit(self.path).path
                with fixture._lock:
                    fixture.requests[path] += 1
                status = 200
                if path in {"/", "/index.html"}:
                    body = fixture.index_body
                    content_type = "text/html; charset=utf-8"
                elif path == "/asset-manifest.json":
                    body = fixture.manifest_body
                    content_type = "application/json"
                elif path in fixture.assets:
                    body = fixture.assets[path]
                    content_type = "application/javascript"
                else:
                    status = 404
                    body = b"not found"
                    content_type = "text/plain"
                self.send_response(status)
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, _format: str, *_args: object) -> None:
                return

        return type(
            "OperationalEvidenceHandler",
            (_Handler,),
            {"do_GET": _Handler._handle_get},
        )

    def __enter__(self) -> _LoopbackFixture:
        self._thread.start()
        return self

    def __exit__(self, *_args: object) -> None:
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=5)


def _scan_config(
    root: Path,
    job_id: str,
    *,
    resolve_sourcemaps: bool = False,
    use_headless: bool = False,
) -> Config:
    config = Config(
        cache_dir=root / "c",
        temp_dir=root / "t",
        job_id=job_id,
        crawler=CrawlerConfig(
            max_depth=0,
            max_pages=1,
            max_js_files=32,
            rate_limit=0,
            max_concurrent=4,
            request_timeout=3,
            page_timeout=3,
            use_headless=use_headless,
            headless_wait_time=0,
            explore_routes=False,
            max_retries=0,
            retry_delay=0,
            max_file_size=1024 * 1024,
        ),
    )
    config.parser.beautify = False
    config.parser.resolve_sourcemaps = resolve_sourcemaps
    config.ensure_dirs()
    return config


async def _local_scan(
    paths: Sequence[Path],
    root: Path,
    job_id: str,
    *,
    resolve_sourcemaps: bool = False,
) -> tuple[Config, Report]:
    config = _scan_config(
        root,
        job_id,
        resolve_sourcemaps=resolve_sourcemaps,
    )
    report = await _run_local_analysis(
        paths=[str(path) for path in paths],
        recursive=False,
        include_json=False,
        verbose=False,
        quiet=True,
        config=config,
    )
    return config, report


async def _remote_scan(
    fixture: _LoopbackFixture,
    root: Path,
    job_id: str,
    *,
    resolve_sourcemaps: bool = False,
    use_headless: bool = False,
) -> tuple[Config, Report]:
    config = _scan_config(
        root,
        job_id,
        resolve_sourcemaps=resolve_sourcemaps,
        use_headless=use_headless,
    )
    report = await BundleInspector(config).scan([fixture.seed_url])
    return config, report


async def _persisted(config: Config, report: Report) -> Report:
    stored = await JobRepository(config.cache_dir).get_report(
        report.job_id,
        "local",
        report.id,
    )
    assert stored is not None
    assert stored.id == report.id
    assert is_canonical_report(stored)
    return stored


def _tail(url: str) -> str:
    return urlsplit(url).path.replace("\\", "/").rsplit("/", 1)[-1]


def _one_finding(
    report: Report,
    *,
    file_tail: str,
    category: Category | None = None,
    value: str | None = None,
    value_type: str | None = None,
) -> Finding:
    matches = [
        finding
        for finding in report.findings
        if _tail(finding.evidence.file_url) == file_tail
        and (category is None or finding.category is category)
        and (value is None or finding.extracted_value == value)
        and (value_type is None or finding.value_type == value_type)
    ]
    assert len(matches) == 1, [
        (
            finding.rule_id,
            finding.category.value,
            _tail(finding.evidence.file_url),
            finding.value_type,
            finding.extracted_value,
        )
        for finding in matches
    ]
    return matches[0]


def _assert_tsx_semantics(findings: Sequence[Finding]) -> None:
    assert any(
        finding.category is Category.ENDPOINT
        and finding.extracted_value == _TSX_ENDPOINT
        for finding in findings
    )
    assert any(
        finding.category is Category.SINK
        and finding.value_type == "dom_html_sink"
        and finding.extracted_value == "innerHTML="
        for finding in findings
    )
    taint = next(
        finding
        for finding in findings
        if finding.category is Category.SINK
        and finding.value_type == "taint_flow"
    )
    assert taint.metadata["confirmed"] is True
    assert taint.metadata["source_kind"] == "location"
    assert taint.metadata["sink"] == "innerhtml="


def _direct_tsx_findings(source: str) -> tuple[str, list[Finding]]:
    parsed = parse_js(source, language_hint="tsx")
    assert parsed.success
    assert parsed.ast is not None
    assert parsed.partial is False
    ir = build_ir(parsed.ast, "file:///direct/component.tsx", "d" * 64)
    assert ir.partial is False
    engine = RuleEngine(Config().rules)
    engine.register_defaults()
    findings = engine.analyze(
        ir,
        AnalysisContext(
            file_url="file:///direct/component.tsx",
            file_hash="d" * 64,
            source_content=source,
        ),
    )
    return parsed.parser_used, findings


def _assert_metadata_contract(report: Report, *, expect_load_context: bool) -> None:
    root = _one_finding(
        report,
        file_tail="app.js",
        category=Category.ENDPOINT,
        value="/api/meta-root",
    )
    assert root.metadata["is_first_party"] is True
    assert root.metadata["imports"] == ["./api.js"]
    assert {
        "source": "./api.js",
        "imported": "loadUsers",
        "local": "loadUsers",
        "kind": "named",
        "scope": "global",
        "is_dynamic": False,
    } in root.metadata["import_bindings"]
    assert "loadUsers" in root.metadata["scoped_calls"]["function:boot"]
    assert root.metadata["enclosing_scope"] == "function:boot"
    assert root.metadata["triage_state"] == "canonical"
    assert root.metadata["effective_noise"] is False
    if expect_load_context:
        asset = next(item for item in report.assets if _tail(item.url) == "app.js")
        exact_contexts = {
            item
            for item in (
                asset.load_context,
                *(provenance.load_context for provenance in asset.provenance),
            )
            if item
        }
        assert root.metadata["load_context"] in exact_contexts
        assert (
            urlsplit(root.metadata["load_context"]).netloc
            == urlsplit(asset.url).netloc
        )

    neutral = _one_finding(
        report,
        file_tail="neutral.js",
        category=Category.ENDPOINT,
        value="/api/meta-neutral",
    )
    assert neutral.metadata["imports"] == []
    assert neutral.metadata["import_bindings"] == []
    assert neutral.metadata["is_first_party"] is True


def test_operational_lane_applicability_is_explicit_and_non_universal() -> None:
    assert {
        name: lane.evidence_modes
        for name, lane in OPERATIONAL_LANES.items()
    } == {
        "metadata_propagation": frozenset({"local", "remote_static"}),
        "first_party_vendor": frozenset({"local", "remote_static"}),
        "runtime_http_vs_websocket": frozenset({"remote_headless"}),
        "typescript_language": frozenset({"direct", "local", "remote_static"}),
        "cross_file_correlation": frozenset({"local", "remote_static"}),
        "sourcemap_enabled_disabled": frozenset({"local", "remote_static"}),
        "headless_runtime_collection": frozenset({"remote_headless"}),
    }
    assert all(lane.excluded_reason for lane in OPERATIONAL_LANES.values())
    assert not all(
        {"direct", "local", "remote_static", "remote_headless"}
        <= lane.evidence_modes
        for lane in OPERATIONAL_LANES.values()
    )


@pytest.mark.asyncio
async def test_metadata_propagates_through_real_local_remote_and_persistence(
    tmp_path: Path,
) -> None:
    sources = {
        "/app.js": (
            'import { loadUsers } from "./api.js";\n'
            "export function boot() {\n"
            '  fetch("/api/meta-root");\n'
            "  return loadUsers();\n"
            "}\n"
        ),
        "/api.js": (
            "export function loadUsers() {\n"
            '  return fetch("/api/meta-leaf");\n'
            "}\n"
        ),
        "/neutral.js": 'fetch("/api/meta-neutral");\n',
    }
    local_dir = tmp_path / "local"
    local_dir.mkdir()
    local_paths = []
    for remote_path, source in sources.items():
        path = local_dir / remote_path.removeprefix("/")
        path.write_text(source, encoding="utf-8")
        local_paths.append(path)

    local_config, local_report = await _local_scan(
        local_paths,
        tmp_path / "local-run",
        "metadata-local",
    )
    _assert_metadata_contract(local_report, expect_load_context=False)
    _assert_metadata_contract(
        await _persisted(local_config, local_report),
        expect_load_context=False,
    )

    with _LoopbackFixture(sources) as fixture:
        remote_config, remote_report = await _remote_scan(
            fixture,
            tmp_path / "remote-run",
            "metadata-remote",
        )
    _assert_metadata_contract(remote_report, expect_load_context=True)
    _assert_metadata_contract(
        await _persisted(remote_config, remote_report),
        expect_load_context=True,
    )


def _assert_vendor_contract(report: Report) -> None:
    vendor_secret = _one_finding(
        report,
        file_tail="react.min.js",
        category=Category.SECRET,
        value_type="aws_access_key",
    )
    assert vendor_secret.metadata["third_party_file"] == "react"
    assert vendor_secret.metadata["is_first_party"] is True
    assert vendor_secret.metadata["likely_fp"] is True
    assert vendor_secret.metadata["effective_noise"] is True
    assert vendor_secret.metadata["effective_severity"] == "info"

    vendor_taint = _one_finding(
        report,
        file_tail="react.min.js",
        category=Category.SINK,
        value_type="taint_flow",
    )
    assert vendor_taint.metadata["third_party_file"] == "react"
    assert vendor_taint.metadata["confirmed"] is True
    assert vendor_taint.metadata["effective_noise"] is False
    assert vendor_taint.metadata.get("likely_fp") is not True

    first_party_secret = _one_finding(
        report,
        file_tail="app.js",
        category=Category.SECRET,
        value_type="aws_access_key",
    )
    assert "third_party_file" not in first_party_secret.metadata
    assert first_party_secret.metadata["is_first_party"] is True
    assert first_party_secret.metadata["effective_noise"] is False


@pytest.mark.asyncio
async def test_first_party_vendor_and_confirmed_noise_invariant_is_operational(
    tmp_path: Path,
) -> None:
    vendor_source = (
        f'const vendorKey = "{_AWS_VENDOR}";\n'
        "const query = location.hash;\n"
        "document.body.innerHTML = query;\n"
    )
    app_source = f'const applicationKey = "{_AWS_FIRST_PARTY}";\n'
    local_dir = tmp_path / "vendor-local"
    vendor_path = local_dir / "vendor" / "react.min.js"
    app_path = local_dir / "app.js"
    vendor_path.parent.mkdir(parents=True)
    vendor_path.write_text(vendor_source, encoding="utf-8")
    app_path.write_text(app_source, encoding="utf-8")

    local_config, local_report = await _local_scan(
        [vendor_path, app_path],
        tmp_path / "vendor-local-run",
        "vendor-local",
    )
    _assert_vendor_contract(local_report)
    _assert_vendor_contract(await _persisted(local_config, local_report))

    sources = {
        "/vendor/react.min.js": vendor_source,
        "/app.js": app_source,
    }
    with _LoopbackFixture(sources) as fixture:
        remote_config, remote_report = await _remote_scan(
            fixture,
            tmp_path / "vendor-remote-run",
            "vendor-remote",
        )
    _assert_vendor_contract(remote_report)
    _assert_vendor_contract(await _persisted(remote_config, remote_report))


@pytest.mark.asyncio
async def test_typescript_language_lane_runs_direct_local_and_remote_static(
    tmp_path: Path,
) -> None:
    tsx_source = (
        "interface P { q: string }; const q: string = location.hash; "
        'const C = () => <div data-api="/api/tsx-modern" '
        "dangerouslySetInnerHTML={{__html:q}} />;"
    )
    js_source = 'fetch("/api/plain-language");\n'

    direct_parser, direct_findings = _direct_tsx_findings(tsx_source)
    assert direct_parser == "tree-sitter-tsx"
    _assert_tsx_semantics(direct_findings)
    plain_direct = parse_js(js_source)
    assert plain_direct.success
    assert plain_direct.parser_used != "tree-sitter-tsx"

    tsx_path = tmp_path / "component.tsx"
    js_path = tmp_path / "plain.js"
    tsx_path.write_text(tsx_source, encoding="utf-8")
    js_path.write_text(js_source, encoding="utf-8")
    _, local_report = await _local_scan(
        [tsx_path, js_path],
        tmp_path / "language-local-run",
        "language-local",
    )
    local_tsx_asset = next(asset for asset in local_report.assets if _tail(asset.url) == "component.tsx")
    local_js_asset = next(asset for asset in local_report.assets if _tail(asset.url) == "plain.js")
    assert (local_tsx_asset.language_hint, local_tsx_asset.parser_used) == (
        "tsx",
        "tree-sitter-tsx",
    )
    assert local_js_asset.language_hint == "javascript"
    assert local_js_asset.parser_used != "tree-sitter-tsx"
    _assert_tsx_semantics([
        finding
        for finding in local_report.findings
        if _tail(finding.evidence.file_url) == "component.tsx"
    ])

    with _LoopbackFixture(
        {"/component.tsx": tsx_source, "/plain.js": js_source}
    ) as fixture:
        _, remote_report = await _remote_scan(
            fixture,
            tmp_path / "language-remote-run",
            "language-remote",
        )
    remote_tsx_asset = next(
        asset for asset in remote_report.assets if _tail(asset.url) == "component.tsx"
    )
    remote_js_asset = next(
        asset for asset in remote_report.assets if _tail(asset.url) == "plain.js"
    )
    assert remote_tsx_asset.language_hint is None
    assert remote_tsx_asset.parser_used == "tree-sitter-tsx"
    assert remote_js_asset.language_hint is None
    assert remote_js_asset.parser_used != "tree-sitter-tsx"
    _assert_tsx_semantics([
        finding
        for finding in remote_report.findings
        if _tail(finding.evidence.file_url) == "component.tsx"
    ])


def _import_file_pairs(report: Report) -> set[frozenset[str]]:
    finding_files = {
        finding.id: _tail(finding.evidence.file_url)
        for finding in report.findings
    }
    return {
        frozenset(
            {
                finding_files[correlation.source_finding_id],
                finding_files[correlation.target_finding_id],
            }
        )
        for correlation in report.correlations
        if correlation.edge_type is EdgeType.IMPORT
        and correlation.source_finding_id in finding_files
        and correlation.target_finding_id in finding_files
    }


def _assert_cross_file_contract(report: Report) -> set[frozenset[str]]:
    pairs = _import_file_pairs(report)
    assert frozenset({"app.js", "api.js"}) in pairs
    assert frozenset({"app.js", "oauth.js"}) not in pairs
    assert all(len(pair) == 2 for pair in pairs)
    return pairs


@pytest.mark.asyncio
async def test_cross_file_import_correlation_uses_real_local_and_remote_assets(
    tmp_path: Path,
) -> None:
    sources = {
        "/app.js": (
            'import { loadApi } from "./api.js";\n'
            "export function boot() {\n"
            '  fetch("/api/correlation-root");\n'
            "  return loadApi();\n"
            "}\n"
        ),
        "/api.js": (
            "export function loadApi() {\n"
            '  return fetch("/api/correlation-leaf");\n'
            "}\n"
        ),
        "/oauth.js": 'fetch("/api/correlation-unrelated");\n',
    }
    local_dir = tmp_path / "correlation-local"
    local_dir.mkdir()
    local_paths = []
    for remote_path, source in sources.items():
        path = local_dir / remote_path.removeprefix("/")
        path.write_text(source, encoding="utf-8")
        local_paths.append(path)

    _, local_forward = await _local_scan(
        local_paths,
        tmp_path / "correlation-local-forward",
        "correlation-local-forward",
    )
    _, local_reverse = await _local_scan(
        list(reversed(local_paths)),
        tmp_path / "correlation-local-reverse",
        "correlation-local-reverse",
    )
    assert _assert_cross_file_contract(local_forward) == _assert_cross_file_contract(
        local_reverse
    )

    with _LoopbackFixture(sources) as forward_fixture:
        remote_config, remote_forward = await _remote_scan(
            forward_fixture,
            tmp_path / "correlation-remote-forward",
            "correlation-remote-forward",
        )
    with _LoopbackFixture(sources, reverse_scripts=True) as reverse_fixture:
        _, remote_reverse = await _remote_scan(
            reverse_fixture,
            tmp_path / "correlation-remote-reverse",
            "correlation-remote-reverse",
        )
    assert _assert_cross_file_contract(remote_forward) == _assert_cross_file_contract(
        remote_reverse
    )
    _assert_cross_file_contract(
        await _persisted(remote_config, remote_forward)
    )


def _issue_codes(report: Report) -> list[str]:
    return [issue.code for issue in report.completeness.issues]


@pytest.mark.asyncio
async def test_sourcemap_enabled_disabled_is_truthful_in_local_and_remote_scans(
    tmp_path: Path,
) -> None:
    source = (
        'fetch("/api/source-map");\n'
        "//# sourceMappingURL=missing.js.map\n"
    )
    source_path = tmp_path / "mapped.js"
    source_path.write_text(source, encoding="utf-8")
    with TemporaryDirectory(prefix="o", dir=tmp_path.parent) as short_name:
        short_root = Path(short_name)
        _, local_disabled = await _local_scan(
            [source_path],
            short_root / "ld",
            "ld",
            resolve_sourcemaps=False,
        )
        _, local_enabled = await _local_scan(
            [source_path],
            short_root / "le",
            "le",
            resolve_sourcemaps=True,
        )
        assert local_disabled.completeness.status.value == "complete"
        assert _issue_codes(local_disabled) == []
        assert local_enabled.completeness.status.value == "partial"
        assert "local_sourcemap_missing" in _issue_codes(local_enabled)

        with _LoopbackFixture({"/mapped.js": source}) as fixture:
            _, remote_disabled = await _remote_scan(
                fixture,
                short_root / "rd",
                "rd",
                resolve_sourcemaps=False,
            )
            _, remote_enabled = await _remote_scan(
                fixture,
                short_root / "re",
                "re",
                resolve_sourcemaps=True,
            )
            missing_map_requests = fixture.requests["/missing.js.map"]
    assert remote_disabled.completeness.status.value == "complete"
    assert _issue_codes(remote_disabled) == []
    assert remote_enabled.completeness.status.value == "partial"
    remote_map_issues = [
        issue
        for issue in remote_enabled.completeness.issues
        if issue.code == "sourcemap_resolution_failed"
    ]
    # The loopback fixture origin is requested like any host: the declared map is fetched once and
    # its 404 is the recorded failure.
    assert len(remote_map_issues) == 1
    assert remote_map_issues[0].details["reason"] == "http_status"
    assert remote_map_issues[0].details["http_status"] == 404
    assert missing_map_requests == 1


class _RuntimeRequest:
    def __init__(self, seed_url: str) -> None:
        self.resource_type = "fetch"
        self.method = "GET"
        self.frame = type("Frame", (), {"url": seed_url})()


class _RuntimeResponse:
    def __init__(self, seed_url: str, url: str) -> None:
        self.url = url
        self.status = 204
        self.headers = {"content-type": "application/json"}
        self.request = _RuntimeRequest(seed_url)


class _RuntimeSocket:
    def __init__(self, url: str) -> None:
        self.url = url
        self._handlers: dict[str, list[Callable[[Any], None]]] = defaultdict(list)

    def on(self, event: str, handler: Callable[[Any], None]) -> None:
        self._handlers[event].append(handler)

    def emit(self, event: str, payload: Any) -> None:
        for handler in self._handlers[event]:
            handler(payload)


class _RuntimePage:
    def __init__(self, seed_url: str) -> None:
        self.url = seed_url
        self._handlers: dict[str, list[Callable[[Any], None]]] = defaultdict(list)

    def on(self, event: str, handler: Callable[[Any], None]) -> None:
        self._handlers[event].append(handler)

    async def goto(self, url: str, *, wait_until: str, timeout: int) -> Any:
        assert wait_until in {"networkidle", "domcontentloaded"}
        assert timeout > 0
        self.url = url
        parsed = urlsplit(url)
        origin = f"{parsed.scheme}://{parsed.netloc}"
        for handler in self._handlers["response"]:
            handler(_RuntimeResponse(url, f"{origin}/api/live"))
        socket = _RuntimeSocket(f"ws://{parsed.netloc}/socket/private")
        for handler in self._handlers["websocket"]:
            handler(socket)
        socket.emit("framesent", "ping")
        return type("NavigationResponse", (), {"status": 200})()


class _FakeCDPSession:
    """The DevTools session the collector's navigation-hop guard opens on a page."""

    def __init__(self) -> None:
        self.sent: list[tuple[str, dict[str, Any]]] = []
        self.handlers: dict[str, Any] = {}

    async def send(self, method: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        self.sent.append((method, dict(params or {})))
        return {"targetInfo": {"targetId": "main-frame"}} if method == "Target.getTargetInfo" else {}

    def on(self, event: str, handler: Any) -> None:
        self.handlers[event] = handler


class _RuntimeContext:
    def __init__(self, seed_url: str) -> None:
        self.page = _RuntimePage(seed_url)
        self.closed = False

    async def new_page(self) -> _RuntimePage:
        return self.page

    async def new_cdp_session(self, page: Any) -> _FakeCDPSession:
        return _FakeCDPSession()

    async def close(self) -> None:
        self.closed = True


@pytest.mark.asyncio
async def test_headless_runtime_collection_keeps_http_websocket_and_dormancy_distinct(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    contexts: list[_RuntimeContext] = []
    collectors: list[HeadlessCollector] = []

    async def fake_setup(collector: HeadlessCollector) -> None:
        collectors.append(collector)
        collector._browser = cast(Any, object())

    async def fake_teardown(collector: HeadlessCollector) -> None:
        collector._browser = None

    async def fake_create_context(
        _collector: HeadlessCollector,
        target_url: str,
        _scope: Any,
    ) -> _RuntimeContext:
        context = _RuntimeContext(target_url)
        contexts.append(context)
        return context

    monkeypatch.setattr(headless_module, "PLAYWRIGHT_AVAILABLE", True)
    monkeypatch.setattr(HeadlessCollector, "setup", fake_setup)
    monkeypatch.setattr(HeadlessCollector, "teardown", fake_teardown)
    monkeypatch.setattr(HeadlessCollector, "_create_context", fake_create_context)

    source = (
        'fetch("/api/live");\n'
        'fetch("/api/dormant-admin");\n'
    )
    with _LoopbackFixture({"/app.js": source}) as fixture:
        remote_config, report = await _remote_scan(
            fixture,
            tmp_path / "headless-runtime-run",
            "headless-runtime",
            use_headless=True,
        )
        expected_websocket = f"ws://{_LOOPBACK_HOST}:{fixture.port}/socket/private"
        expected_http = f"http://{_LOOPBACK_HOST}:{fixture.port}/api/live"

    assert contexts and all(context.closed for context in contexts)
    assert len(collectors) == 1
    collector = collectors[0]
    assert collector.runtime_request_evidence == {
        ("GET", expected_http): frozenset({"response_success"})
    }
    assert collector.websocket_evidence == {
        expected_websocket: frozenset(
            {"request_sent", "handshake_confirmed", "frame_sent"}
        )
    }
    assert collector.observed_requests == {("GET", expected_http)}
    assert collector.observed_websockets == {expected_websocket}
    assert runtime_observation_marker(report) == {
        "revision": "runtime-observation-marker-v2",
        "state": "collected",
        "observed_request_count": 1,
        "reason_code": "collector_evidence_complete",
    }
    live = _one_finding(
        report,
        file_tail="app.js",
        category=Category.ENDPOINT,
        value="/api/live",
    )
    assert live.metadata["observed_at_runtime"] is True
    assert live.metadata.get("dormant") is not True

    dormant = _one_finding(
        report,
        file_tail="app.js",
        category=Category.ENDPOINT,
        value="/api/dormant-admin",
    )
    assert dormant.metadata["dormant"] is True
    assert dormant.metadata["observed_at_runtime"] is False
    assert "dormant_endpoint" in dormant.tags

    websocket = next(
        finding
        for finding in report.findings
        if finding.rule_id == "runtime_observed_endpoint"
        and finding.extracted_value == expected_websocket
    )
    assert websocket.value_type == "websocket_url"
    assert websocket.metadata["transport"] == "websocket"
    assert websocket.metadata["observed_at_runtime"] is True
    assert not any(
        finding.rule_id == "runtime_observed_endpoint"
        and finding.metadata.get("transport") == "http"
        for finding in report.findings
    )

    stored = await _persisted(remote_config, report)
    assert runtime_observation_marker(stored) == runtime_observation_marker(report)
    assert any(
        finding.rule_id == "runtime_observed_endpoint"
        and finding.metadata.get("transport") == "websocket"
        for finding in stored.findings
    )
    assert any(
        finding.metadata.get("dormant") is True
        for finding in stored.findings
    )
