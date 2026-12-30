"""F01 §15: one ``scan --targets-file`` over local sites produces one merged report.

Four loopback sites: ``alpha`` (two entries, its own JS and secret, and a link into ``beta``),
``beta`` (its own JS and a page-relative endpoint), ``gamma`` (an unreachable port) and ``cdn``
(a script ``alpha`` and ``beta`` both load from the same URL).
"""

from __future__ import annotations

import json
import re
import socket
import threading
from collections import Counter
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest
from click.testing import CliRunner

import bundleInspector.cli as cli
from bundleInspector.core.multi_target import MANIFEST_NAME
from bundleInspector.core.targets import target_id
from tests.fixtures.fake_secrets import FAKE_GITHUB_PAT, FAKE_STRIPE_LIVE

_EMPTY_TARGET_IDS = re.compile(
    r"\.findings\[\d+\]\.metadata\.request_reconstruction\.url\.absolute\[\d+\]\.target_ids"
    r"|\.server_info\.hosts\[\d+\]\.target_ids"
)


def _target_id_fields(node: Any, path: str) -> Iterator[tuple[str, Any]]:
    """Every `target_ids` / `first_party_target_ids` key in a JSON report, with its path."""
    if isinstance(node, dict):
        for key, value in node.items():
            if key in ("target_ids", "first_party_target_ids"):
                yield f"{path}.{key}", value
            yield from _target_id_fields(value, f"{path}.{key}")
    elif isinstance(node, list):
        for index, value in enumerate(node):
            yield from _target_id_fields(value, f"{path}[{index}]")


_HOST = "127.0.0.1"


class _Site:
    """One loopback site serving fixed pages and recording every requested path."""

    def __init__(self) -> None:
        self.pages: dict[str, tuple[str, str]] = {}
        self.requests: Counter[str] = Counter()
        site = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                path = self.path.split("?", 1)[0]
                site.requests[path] += 1
                page = site.pages.get(path)
                body = (page[1] if page else "not found").encode("utf-8")
                self.send_response(200 if page else 404)
                self.send_header("Content-Type", page[0] if page else "text/plain")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, format: str, *args: Any) -> None:
                return None

        self.server = ThreadingHTTPServer((_HOST, 0), Handler)
        self.server.daemon_threads = True
        self.origin = f"http://{_HOST}:{self.server.server_address[1]}"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    def html(self, path: str, body: str) -> None:
        self.pages[path] = ("text/html; charset=utf-8", f"<!doctype html><html><body>{body}</body></html>")

    def js(self, path: str, body: str) -> None:
        self.pages[path] = ("application/javascript", body)


def _unused_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        probe.bind((_HOST, 0))
        return int(probe.getsockname()[1])


@pytest.fixture
def sites() -> Iterator[dict[str, _Site]]:
    alpha, beta, cdn = _Site(), _Site(), _Site()
    shared = f"{cdn.origin}/shared.js"
    alpha.html("/", (
        f'<script src="/alpha.js"></script><script src="{shared}"></script>'
        f'<a href="/admin">admin</a><a href="{beta.origin}/linked-from-alpha">beta</a>'
    ))
    alpha.html("/admin", '<script src="/alpha.js"></script>')
    alpha.js("/alpha.js", f'const alphaToken = "{FAKE_GITHUB_PAT}";\n')
    beta.html("/", f'<script src="/beta.js"></script><script src="{shared}"></script>')
    beta.html("/linked-from-alpha", '<script src="/linked.js"></script>')
    beta.js("/beta.js", 'fetch("/api/beta/users");\n')
    beta.js("/linked.js", "const linked = true;\n")
    cdn.js("/shared.js", f'const sharedKey = "{FAKE_STRIPE_LIVE}";\n')
    for site in (alpha, beta, cdn):
        site.thread.start()
    try:
        yield {"alpha": alpha, "beta": beta, "cdn": cdn}
    finally:
        for site in (alpha, beta, cdn):
            site.server.shutdown()
            site.server.server_close()


def test_a_targets_file_scan_merges_every_target_into_one_report(
    tmp_path: Path, sites: dict[str, _Site],
) -> None:
    alpha, beta = sites["alpha"], sites["beta"]
    gamma = f"http://{_HOST}:{_unused_port()}"
    targets = tmp_path / "targets.txt"
    targets.write_text("\n".join([
        f"{alpha.origin}/", f"{alpha.origin}/admin", f"{beta.origin}/", f"{gamma}/", "",
    ]), encoding="utf-8")
    config = tmp_path / "config.json"
    config.write_text(json.dumps({
        "cache_dir": str(tmp_path / "cache"),
        "crawler": {"rate_limit": 0, "max_retries": 0, "retry_delay": 0, "request_timeout": 10},
    }), encoding="utf-8")
    output = tmp_path / "report.json"

    def scan(*extra: str) -> dict[str, Any]:
        result = CliRunner().invoke(cli.main, [
            "scan", "--targets-file", str(targets), "--no-headless", "--quiet", "--config",
            str(config), "--job-id", "fixture", "--format", "json", "--output", str(output),
            "--target-concurrency", "3", *extra,
        ])
        assert result.exit_code == 0, result.output
        loaded: dict[str, Any] = json.loads(output.read_text(encoding="utf-8"))
        return loaded

    report = scan()

    alpha_id = target_id(f"origin:{alpha.origin}")
    beta_id = target_id(f"origin:{beta.origin}")
    gamma_id = target_id(f"origin:{gamma}")
    assert [(t["id"], t["status"]) for t in report["targets"]] == [
        (alpha_id, "complete"), (beta_id, "complete"), (gamma_id, "failed"),
    ]
    assert report["targets"][0]["entry_urls"] == [f"{alpha.origin}/", f"{alpha.origin}/admin"]

    # The shared script's secret is one finding of both targets, counted once.
    shared = [f for f in report["findings"] if f["evidence"]["file_url"].endswith("/shared.js")]
    assert len(shared) == 1
    assert shared[0]["target_ids"] == sorted([alpha_id, beta_id])
    # alpha's own script is first-party for alpha only.
    (alpha_js,) = [a for a in report["assets"] if a["url"] == f"{alpha.origin}/alpha.js"]
    assert alpha_js["target_ids"] == [alpha_id]
    assert alpha_js["first_party_target_ids"] == [alpha_id]
    # Every finding and asset belongs to a target.
    assert all(f["target_ids"] for f in report["findings"])
    assert all(a["target_ids"] for a in report["assets"])

    # alpha's sub-job did not follow its link into beta.
    assert beta.requests["/linked-from-alpha"] == 0
    assert beta.requests["/"] >= 1 and alpha.requests["/admin"] >= 1

    issues = {(i["code"], i["details"].get("target_id")) for i in report["completeness"]["issues"]}
    assert ("multi_target_target_failed", gamma_id) in issues
    assert report["completeness"]["status"] == "partial"
    manifest = json.loads((tmp_path / "cache" / "fixture" / MANIFEST_NAME).read_text("utf-8"))
    assert [(item["id"], item["status"]) for item in manifest["targets"]] == [
        (alpha_id, "complete"), (beta_id, "complete"), (gamma_id, "failed"),
    ]

    # `--resume` reuses the complete targets' stored reports without a request; only the failed
    # target runs again, and the merged result is the same.
    requested = (sum(alpha.requests.values()), sum(beta.requests.values()))
    resumed = scan("--resume")
    assert (sum(alpha.requests.values()), sum(beta.requests.values())) == requested
    assert [(t["id"], t["status"]) for t in resumed["targets"]] == [
        (alpha_id, "complete"), (beta_id, "complete"), (gamma_id, "failed"),
    ]
    assert sorted(f["id"] for f in resumed["findings"]) == sorted(f["id"] for f in report["findings"])


@pytest.mark.parametrize("mode", ["origin", "single"])
def test_one_target_or_single_mode_reports_no_target_fields(
    tmp_path: Path, sites: dict[str, _Site], mode: str,
) -> None:
    # F01 §16.3/§16.4: one origin (several entries), and `--target-mode single` over two
    # origins, run the unchanged single job: no `targets`, no per-item target ids.
    alpha, beta = sites["alpha"], sites["beta"]
    urls = [f"{alpha.origin}/", f"{alpha.origin}/admin"]
    if mode == "single":
        urls.append(f"{beta.origin}/")
    config = tmp_path / "config.json"
    config.write_text(json.dumps({
        "cache_dir": str(tmp_path / "cache"),
        "crawler": {"rate_limit": 0, "max_retries": 0, "retry_delay": 0, "request_timeout": 10},
    }), encoding="utf-8")
    output = tmp_path / "report.json"
    result = CliRunner().invoke(cli.main, [
        "scan", *urls, "--target-mode", mode, "--no-headless", "--quiet", "--config", str(config),
        "--job-id", f"single-{mode}", "--format", "json", "--output", str(output),
    ])
    assert result.exit_code == 0, result.output
    text = output.read_text(encoding="utf-8")
    report = json.loads(text)
    assert report["seed_urls"] == urls
    assert report["findings"]
    assert "targets" not in report
    # No Report/JSAsset/Finding target fields (F01 §6, §16.3 item 3). The only `target_ids` left are
    # the F02 §14.1 `AbsoluteUrl` entries of a request URL and the hosts of the server information,
    # which are empty outside a multi-target run.
    for item in (*report["findings"], *report["assets"]):
        assert "target_ids" not in item and "first_party_target_ids" not in item
    assert '"first_party_target_ids"' not in text
    for path, value in _target_id_fields(report, ""):
        assert _EMPTY_TARGET_IDS.fullmatch(path), path
        assert value == [], path
    assert "multi_target" not in report["config"]
    assert not (tmp_path / "cache" / f"single-{mode}" / MANIFEST_NAME).exists()


def test_a_targets_file_scan_renders_one_dashboard_for_every_target(
    tmp_path: Path, sites: dict[str, _Site],
) -> None:
    # F01 §17 item 1: one `scan --targets-file` run writes one dashboard that holds every target.
    alpha, beta = sites["alpha"], sites["beta"]
    targets = tmp_path / "targets.txt"
    targets.write_text(f"{alpha.origin}/\n{beta.origin}/\n", encoding="utf-8")
    config = tmp_path / "config.json"
    config.write_text(json.dumps({
        "cache_dir": str(tmp_path / "cache"),
        "crawler": {"rate_limit": 0, "max_retries": 0, "retry_delay": 0, "request_timeout": 10},
    }), encoding="utf-8")
    output = tmp_path / "report.html"
    result = CliRunner().invoke(cli.main, [
        "scan", "--targets-file", str(targets), "--no-headless", "--quiet", "--config", str(config),
        "--job-id", "dashboard", "--format", "html", "--output", str(output),
    ])
    assert result.exit_code == 0, result.output
    html = output.read_text(encoding="utf-8")
    marker = '<script id="bundleInspector-dashboard-model" type="application/json">'
    assert html.count(marker) == 1
    start = html.index(marker) + len(marker)
    model = json.loads(html[start:html.index("</script>", start)])
    alpha_id = target_id(f"origin:{alpha.origin}")
    beta_id = target_id(f"origin:{beta.origin}")
    assert model["schema"] == 2
    assert [(t["id"], t["status"]) for t in model["targets"]] == [
        (alpha_id, "complete"), (beta_id, "complete"),
    ]
    # Every record is attributed: the rollups hold the two targets and no unattributed bucket.
    assert set(model["rollups_by_target"]) == {alpha_id, beta_id}
    assert all(model["rollups_by_target"][tid]["findings_total"] for tid in (alpha_id, beta_id))
    assert {key for key, rows in model["facets"]["target"].items() if rows} == {alpha_id, beta_id}
