"""The catalogue against the recorded answers of real servers (``tests/fixtures/server_lab.json``).

Record again with ``python scripts/server_lab.py record <laboratory.json>``.
"""

from __future__ import annotations

import asyncio
import json
import re
from typing import Any

import pytest

from bundleInspector.core.server_info.report import build_server_info
from scripts import server_lab

SERVERS: list[dict[str, Any]] = json.loads(server_lab.RECORDS.read_text(encoding="utf-8"))["servers"]
# What stays without its name, because its answers are those of the library it is written with or of the
# server behind it. The result has to say nothing then, or no more than what is certain.
NOT_TOLD = {
    "traefik": {"go"},
    "traefik-tls": {"go"},
    "traefik-sni-strict": {"go"},
    "haproxy": {"nodejs"},
    "haproxy-nginx": {"nginx"},
    "haproxy-tomcat": {"tomcat", "java"},
}
NOT_TOLD_WITHOUT_NAMES: dict[str, set[str]] = {**NOT_TOLD, "waitress": set()}


def _numbers(version: str) -> tuple[int, ...]:
    return tuple(int(part) for part in re.findall(r"\d+", version))


def _replayed(stored: dict[str, Any], *, named: bool, thorough: bool = False) -> tuple[Any, list[Any]]:
    state = asyncio.run(server_lab.replay(stored, named=named, thorough=thorough))
    return state, [product for host in build_server_info(state).hosts for product in host.products]


@pytest.mark.parametrize("named", [True, False], ids=["named", "hidden"])
@pytest.mark.parametrize("stored", SERVERS, ids=[server["label"] for server in SERVERS])
def test_a_real_server_is_recognised_and_never_taken_for_another(stored: dict[str, Any], named: bool) -> None:
    not_told = (NOT_TOLD if named else NOT_TOLD_WITHOUT_NAMES).get(stored["label"])
    encrypted = stored["origin"].startswith("https:")
    for thorough in (False, True):  # what a scan asks, and everything
        state, products = _replayed(stored, named=named, thorough=thorough)
        found = {product.product_id for product in products}
        assert found <= set(stored["products"])
        if not_told is None:
            assert stored["products"][0] in found
        else:
            assert found == not_told  # with more than that the list is out of date
        assert "internal_error" not in {row["reason_code"] for origin in state.probed.values() for row in origin.values()}
        rows = {group: row["outcome"] for origin in state.probed.values() for group, row in origin.items()}
    # The second pass has used every answer.
    assert {group for group, outcome in rows.items() if outcome == "completed"} >= {"methods", "rawhttp"} | (
        {"tls", "tls_anomaly"} if encrypted else set())


@pytest.mark.parametrize("stored", SERVERS, ids=[server["label"] for server in SERVERS])
def test_a_told_version_is_the_version_that_runs(stored: dict[str, Any]) -> None:
    _, products = _replayed(stored, named=True)
    first = next((product for product in products if product.product_id == stored["products"][0]), None)
    if first is None or first.version is None or not stored["version"][0].isdigit():
        return
    running, version = _numbers(stored["version"]), first.version
    if version.text:
        told = _numbers(version.text)
        assert told[:len(running)] == running[:len(told)]
    if version.minimum:
        assert running >= _numbers(version.minimum)
    if version.maximum_exclusive:
        assert running < _numbers(version.maximum_exclusive)


def test_the_conditions_of_a_rule_see_the_headers_of_a_refusal() -> None:
    stored = next(server for server in SERVERS if server["label"] == "go")
    other = json.loads(json.dumps(stored).replace("text/plain; charset=utf-8", "text/plain; charset=UTF-8"))

    def rules(server: dict[str, Any]) -> set[str]:
        state, _ = _replayed(server, named=True, thorough=True)
        return {rule for host in state.facts.hosts.values() for fact in host.facts.values() for rule in fact.signatures}

    assert "http.page.go-parse" in rules(stored)
    assert "http.page.go-parse" not in rules(other)


def test_the_records_hold_nothing_of_the_machine_they_were_made_on() -> None:
    text = server_lab.RECORDS.read_text(encoding="utf-8")
    assert all(re.fullmatch(r"https?://localhost:\d+", server["origin"]) for server in SERVERS)
    assert not re.search(r"/home/|/mnt/|/Users/|[A-Za-z]:\\\\", text)
    assert len({server["label"] for server in SERVERS}) == len(SERVERS)


def test_only_servers_of_ones_own_are_recorded(tmp_path: Any) -> None:
    laboratory = tmp_path / "lab.json"
    entry = {"label": "x", "products": ["x"], "version": "1", "settings": "", "origin": "http://8.8.8.8"}
    laboratory.write_text(json.dumps([entry]), encoding="utf-8")
    with pytest.raises(SystemExit, match="only loopback and private"):
        server_lab.main(["record", str(laboratory), "--records", str(tmp_path / "out.json")])
    assert not (tmp_path / "out.json").exists()


def test_show_reads_the_records_without_a_network(capsys: pytest.CaptureFixture[str]) -> None:
    assert server_lab.main(["show", "nginx-1.26", "--hidden-names"]) == 0
    shown = capsys.readouterr().out
    assert "== nginx-1.26: nginx" in shown
    assert re.search(r"front +nginx +9\d\d", shown)
