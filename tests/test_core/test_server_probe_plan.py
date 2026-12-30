"""Who is probed, how often, how fast, when it stops, and what a resumed or shared scan repeats."""

from __future__ import annotations

import asyncio
import itertools
import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from bundleInspector.collector.scope import ScopePolicy
from bundleInspector.config import SERVER_PROBE_GROUPS, ScopeConfig, ServerInfoConfig
from bundleInspector.core.server_info.probes import groups as group_table
from bundleInspector.core.server_info.probes import plan, transport
from bundleInspector.core.server_info.probes.plan import (
    ORIGIN_GROUPS,
    BudgetSpent,
    HostPace,
    HostStopped,
    NotApplicable,
    OriginBudget,
    OriginProbe,
    ProbeOwnerGone,
    ServerProbeCache,
    refuse_reason,
)
from bundleInspector.core.server_info.state import ServerInfoState
from bundleInspector.storage.atomic import AtomicCommitError
from tests.fixtures.probe_server import FakeServer, Lab, no_waiting, reply

LIMITS = {spec.name: (spec.minimum, spec.maximum) for spec in ORIGIN_GROUPS}
ORDER = [spec.name for spec in ORIGIN_GROUPS]


def ok(asked: Any) -> bytes:
    return reply(404, "<html><body>nothing here</body></html>", phrase="Not Found")


# --- budget ---------------------------------------------------------------------------------------


def test_the_groups_run_in_the_documented_order() -> None:
    assert [*ORDER, "dns", "origin"] == list(SERVER_PROBE_GROUPS)
    assert sorted(group_table.GROUPS) == sorted(ORDER)


def test_no_choice_of_groups_exceeds_the_limit() -> None:
    chosen = [subset for size in (1, 2, 3, len(ORDER)) for subset in itertools.combinations(ORDER, size)]
    for cap in range(1, 65):
        for names in chosen:
            budget = OriginBudget(names, cap)
            assert budget.granted == OriginBudget(names, cap).granted
            assert sum(budget.granted.values()) + budget.pool == cap
            sent = 0
            for name in ORDER:
                if budget.open(name):
                    assert LIMITS[name][0] <= budget.left(name) <= LIMITS[name][1]
                    while budget.take(name):
                        sent += 1
                    budget.close(name)
            assert sent <= min(cap, sum(LIMITS[name][1] for name in names))


def test_what_a_group_leaves_goes_to_the_ones_after_it() -> None:
    budget = OriginBudget(["icon", "notfound", "waf"], 10)
    assert budget.granted == {"icon": 3, "notfound": 2}  # the last one needs nine
    assert budget.open("icon") and budget.take("icon")
    budget.close("icon")
    assert budget.open("notfound")
    budget.close("notfound")  # nothing to ask
    assert budget.open("waf") and budget.left("waf") == 9
    assert [budget.take("waf") for _ in range(10)] == [True] * 9 + [False]
    assert not budget.open("range") and not budget.take("range") and budget.left("range") == 0


def test_forty_requests_are_enough_for_every_group() -> None:
    budget = OriginBudget(ORDER, ServerInfoConfig().max_requests_per_origin)
    assert budget.granted == {name: most for name, (_, most) in LIMITS.items()}


# --- the gate -------------------------------------------------------------------------------------


@pytest.mark.parametrize("url, reason", [
    ("https://app.example.com/x", None),
    ("https://app.example.com:8443/x", "not_contacted"),  # a port of its own is a server of its own
    ("https://api.example.com/x", "not_contacted"),
    ("https://other.net/x", "scope"),
    ("https://app.example.com/logout", "session_ending"),
    ("https://app.example.com/?next=1&action=signout", "session_ending"),
    ("ftp://app.example.com/x", "url"),
    ("https://app.example.com/\x00", "url"),
])
def test_the_gate_names_what_it_refuses(url: str, reason: str | None) -> None:
    scope = ScopePolicy(ScopeConfig(allowed_domains=["*.example.com"]))
    contacted = frozenset({"https://app.example.com:443", "https://other.net:443"})
    assert refuse_reason(url, scope=scope, contacted=contacted) == reason


async def test_nothing_is_sent_to_a_host_that_was_only_named(monkeypatch: pytest.MonkeyPatch) -> None:
    no_waiting(monkeypatch)
    async with FakeServer(ok) as outside, FakeServer(
            lambda asked: reply(302, headers=[("Location", f"{outside.origin}/icon.png")], phrase="Found")) as inside:
        lab = Lab(["icon", "notfound"])
        page = f'<link rel="icon" href="/moved.ico"><link rel="icon" href="{outside.origin}/i.png"><script src="{outside.origin}/a.js">'
        await lab.collect(f"{inside.origin}/", body=page)
        await lab.run()
        assert outside.connections == 0  # neither its icon nor the redirect to it
        assert [line.split()[1] for line in inside.lines][0] == "/moved.ico"


async def test_random_paths_stay_under_the_allowed_ones(monkeypatch: pytest.MonkeyPatch) -> None:
    no_waiting(monkeypatch)
    async with FakeServer(ok) as server:
        lab = Lab(["notfound", "rawhttp", "icon"], scope=ScopePolicy(ScopeConfig(
            allowed_domains=["localhost"], allowed_paths=["/shop/", "/api"])))
        await lab.collect(f"{server.origin}/shop/index.html")
        await lab.run()
        assert server.asked and all(asked.path.startswith("/shop/") for asked in server.asked)
        assert lab.rows(server.origin)["icon"] == (0, "skipped", None)  # /favicon.ico is not allowed


async def test_a_pattern_of_paths_leaves_no_room_for_a_random_one(monkeypatch: pytest.MonkeyPatch) -> None:
    no_waiting(monkeypatch)
    async with FakeServer(ok) as server:
        lab = Lab(["notfound"], scope=ScopePolicy(ScopeConfig(allowed_domains=["localhost"], denied_paths=["/"])))
        await lab.collect(f"{server.origin}/")
        await lab.run()
        assert not server.asked


async def test_excluded_page_hosts_and_origins_over_the_limit_are_left_out(monkeypatch: pytest.MonkeyPatch) -> None:
    no_waiting(monkeypatch)
    async with FakeServer(ok) as one, FakeServer(ok) as two, FakeServer(ok) as three:
        lab = Lab(["notfound"], changes={"max_origins": 1})
        for server in (one, two, three):
            await lab.collect(f"{server.origin}/")
        lab.state.facts.seeds.add(two.origin)
        report = await lab.run(excluded=lambda url: url.startswith(one.origin))
        assert (one.connections, three.connections) == (0, 0) and two.connections
        assert lab.rows(three.origin) == {"notfound": (0, "skipped", "probe_budget")}
        assert one.origin not in lab.state.probed
        assert (report.state, report.reason_code) == ("partial", "probe_budget")


# --- what is sent ---------------------------------------------------------------------------------


async def test_probes_carry_no_cookie_and_no_credential(monkeypatch: pytest.MonkeyPatch) -> None:
    no_waiting(monkeypatch)
    async with FakeServer(lambda asked: reply(404, "none", [("Set-Cookie", "sid=1; path=/")], phrase="Not Found")) as server:
        lab = Lab(["icon", "notfound", "methods", "rawhttp", "waf"])
        await lab.collect(f"{server.origin}/", headers=[("Content-Type", "text/html"), ("Set-Cookie", "sid=0; path=/")])
        await lab.run()
        assert len(server.asked) > 10
        for asked in server.asked:
            assert not {"cookie", "authorization", "referer", "origin"} & set(asked.headers), asked.line


async def test_the_same_host_is_asked_one_after_the_other(monkeypatch: pytest.MonkeyPatch) -> None:
    pauses = no_waiting(monkeypatch)
    async with FakeServer(ok) as one, FakeServer(ok) as two:  # two ports of one host
        lab = Lab(["notfound", "methods"], changes={"probe_interval_s": 7.0})
        await lab.collect(f"{one.origin}/")
        await lab.collect(f"{two.origin}/")
        await lab.run()
        sent = len(one.asked) + len(two.asked)
        waits = [seconds for seconds in pauses if seconds > 1]
        assert len(waits) == sent - 1 and all(6.0 < seconds <= 7.0 for seconds in waits)


async def test_answers_to_malformed_requests_do_not_slow_the_scan_down(monkeypatch: pytest.MonkeyPatch) -> None:
    no_waiting(monkeypatch)
    codes = itertools.cycle((501, 505))
    async with FakeServer(lambda asked: reply(next(codes), "no", phrase="No")) as server:
        lab = Lab(["methods", "rawhttp"])
        errors: list[int] = []

        async def record(url: str, status: int) -> None:
            errors.append(status)

        monkeypatch.setattr(lab.limiter, "record_error", record)
        await lab.collect(f"{server.origin}/")
        await lab.run()
        assert len(server.asked) == 6 and not errors


# --- when it stops --------------------------------------------------------------------------------

CLOUDFLARE_CHALLENGE = reply(403, "<html><title>Just a moment...</title></html>", [
    ("Server", "cloudflare"), ("CF-RAY", "8f1c2ab34d5e6f70-ICN"), ("cf-mitigated", "challenge")], phrase="Forbidden")
WORDFENCE = reply(503, (
    "<html><head><title>Your access to this site has been limited</title></head><body><h1>Your access to this site has been "
    "limited</h1><p>Generated by Wordfence at Fri, 5 Jul 2024</p></body></html>"), phrase="Service Unavailable")


@pytest.mark.parametrize("answer, sent", [
    (reply(429, "slow", phrase="Too Many Requests"), 1),
    (reply(503, "later", [("Retry-After", "60")], phrase="Unavailable"), 1),
    (CLOUDFLARE_CHALLENGE, 1),
    # One lost connection can be an accident. Only ordinary requests count: the first and the last here.
    (None, 1 + 2 + 4 + 1),
], ids=["429", "retry-after", "challenge", "resets"])
async def test_the_host_is_left_alone_after_a_refusal(
    answer: bytes | None, sent: int, monkeypatch: pytest.MonkeyPatch,
) -> None:
    no_waiting(monkeypatch)
    async with FakeServer(lambda asked: answer) as server, FakeServer(ok) as other:
        lab = Lab(["notfound", "methods", "rawhttp", "waf"])
        lab.scope = ScopePolicy(ScopeConfig(allowed_domains=["localhost", "127.0.0.1"]))
        elsewhere = other.origin.replace("localhost", "127.0.0.1")
        await lab.collect(f"{server.origin}/", headers=[("Server", "nginx"), ("Content-Type", "text/html")])
        await lab.collect(f"{elsewhere}/")
        report = await lab.run()
        assert len(server.asked) == sent
        rows = lab.rows(server.origin)
        if sent == 1:
            assert all(row[1:] == ("stopped", "blocked_by_edge") for row in rows.values())
        assert rows["waf"] == (int(sent > 1), "stopped", "blocked_by_edge")
        assert (report.state, report.reason_code) == ("partial", "blocked_by_edge")
        assert len(other.asked) > 8 and lab.rows(elsewhere)["waf"][1] == "completed"
        host = next(host for host in report.hosts if host.origin == server.origin)
        assert "nginx" in {product.product_id for product in host.products}  # what was known stays


@pytest.mark.parametrize("groups, kinds", [
    (["notfound", "icon"], ["stopped", "completed"]),  # the second answer of this kind ends it
    (["waf"], ["completed"]),
], ids=["ordinary", "comparison"])
async def test_a_site_that_is_down_is_not_asked_on(
    groups: list[str], kinds: list[str], monkeypatch: pytest.MonkeyPatch,
) -> None:
    no_waiting(monkeypatch)
    down = reply(503, "No server is available.", phrase="Service Unavailable")
    async with FakeServer(lambda asked: down) as server:
        lab = Lab(groups)
        lab.limiter.max_interval = 0.0  # it waits longer after every 503
        await lab.collect(f"{server.origin}/", 503)
        await lab.run()
        rows = lab.rows(server.origin)
        assert sorted(row[1] for row in rows.values()) == sorted(kinds)
        assert len(server.asked) == (2 if len(groups) == 2 else 3)
        assert {fact.value for fact in lab.state.facts.hosts[server.origin].facts.values() if fact.field == "waf"} == (
            {"undecided:unstable"} if groups == ["waf"] else set())


async def test_a_sudden_refusal_is_reported_as_one(monkeypatch: pytest.MonkeyPatch) -> None:
    no_waiting(monkeypatch)
    answers = iter([reply(404, "none", phrase="Not Found"), reply(403, "no", phrase="Forbidden")])
    async with FakeServer(lambda asked: next(answers)) as server:
        lab = Lab(["notfound", "methods"])
        await lab.collect(f"{server.origin}/")
        report = await lab.run()
        assert len(server.asked) == 2
        assert report.hosts[0].notes == ["client_penalised"]


async def test_a_lockout_page_says_that_this_client_is_locked_out(monkeypatch: pytest.MonkeyPatch) -> None:
    no_waiting(monkeypatch)
    async with FakeServer(lambda asked: WORDFENCE) as server:
        lab = Lab(["notfound", "methods"])
        await lab.collect(f"{server.origin}/")
        report = await lab.run()
        assert len(server.asked) == 1 and "client_penalised" in report.hosts[0].notes


# --- failures stay here ---------------------------------------------------------------------------


@pytest.mark.parametrize("broken", ORDER)
async def test_a_group_that_breaks_costs_only_itself(broken: str, monkeypatch: pytest.MonkeyPatch) -> None:
    async def fine(probe: OriginProbe) -> bool:
        return True

    async def fails(probe: OriginProbe) -> bool:
        raise RuntimeError("a bug")

    monkeypatch.setattr(group_table, "GROUPS", {name: fails if name == broken else fine for name in ORDER})
    lab = Lab(ORDER)
    await lab.collect("http://localhost:9/")
    report = await lab.run()
    rows = lab.rows("http://localhost:9")
    assert rows[broken] == (0, "failed", "internal_error")
    assert {row[1] for name, row in rows.items() if name != broken} == {"completed"}
    assert (report.state, report.reason_code) == ("partial", "internal_error")


@pytest.mark.parametrize("error, row", [
    (NotApplicable(), (0, "skipped", None)), (BudgetSpent(), (0, "stopped", "probe_budget")),
    (HostStopped(), (0, "stopped", "blocked_by_edge")),
])
async def test_how_a_group_ends(error: Exception, row: tuple[Any, ...], monkeypatch: pytest.MonkeyPatch) -> None:
    async def ends(probe: OriginProbe) -> bool:
        raise error

    monkeypatch.setattr(group_table, "GROUPS", {"icon": ends})
    lab = Lab(["icon"])
    await lab.collect("http://localhost:9/")
    await lab.run()
    assert lab.rows("http://localhost:9") == {"icon": row}


async def test_a_damaged_store_ends_the_scan() -> None:
    lab = Lab(["notfound"])

    async def save() -> None:
        raise AtomicCommitError(Path("state.json"), operation="replace", cause=OSError("disk"))

    await lab.collect("http://localhost:9/")
    with pytest.raises(AtomicCommitError):
        await lab.run(save=save)


async def test_no_answer_at_all_is_a_failure_without_a_reason(monkeypatch: pytest.MonkeyPatch) -> None:
    no_waiting(monkeypatch)
    async with FakeServer(ok) as server:
        origin = server.origin
    lab = Lab(["notfound"])  # nothing listens there any more
    await lab.collect(f"{origin}/")
    report = await lab.run()
    assert lab.rows(origin) == {"notfound": (1, "failed", None)}
    assert (report.state, report.reason_code) == ("partial", None)
    lab.state.note_report(report)
    details = lab.state.note_details()
    assert details is not None and details["reason"] == "no_answer"


# --- stopping and going on ------------------------------------------------------------------------


async def test_a_resumed_scan_repeats_nothing_and_ends_the_same(monkeypatch: pytest.MonkeyPatch) -> None:
    no_waiting(monkeypatch)
    groups = ["icon", "notfound", "methods", "rawhttp", "waf"]
    async with FakeServer(ok) as one, FakeServer(ok) as two:
        async def collected() -> Lab:
            lab = Lab(groups, scope=ScopePolicy(ScopeConfig(allowed_domains=["localhost", "127.0.0.1"])))
            await lab.collect(f"{one.origin}/", headers=[("Server", "nginx/1.24.0"), ("Content-Type", "text/html")])
            await lab.collect(f"{two.origin}/")
            return lab

        whole = (await (await collected()).run()).model_dump(mode="json")
        sent = (len(one.asked), len(two.asked))
        one.asked.clear()
        two.asked.clear()
        first = await collected()
        saved: list[Any] = []
        written = asyncio.Event()

        async def save() -> None:
            saved.append(json.loads(json.dumps(first.state.to_state())))
            written.set()

        ending = asyncio.ensure_future(first.run(save=save))
        await written.wait()
        ending.cancel()
        with pytest.raises(asyncio.CancelledError):
            await ending
        second = await collected()
        second.state = ServerInfoState(second.state.config)
        second.state.restore(saved[0])
        again = await second.run()
        assert (len(one.asked), len(two.asked)) == sent
        assert again.model_dump(mode="json") == whole


async def test_the_end_of_the_time_keeps_what_was_sent(monkeypatch: pytest.MonkeyPatch) -> None:
    async def slow(asked: Any) -> bytes:
        await asyncio.sleep(30)
        return b""

    async with FakeServer(slow) as server:
        lab = Lab(["icon", "notfound", "dns"], changes={"probe_timeout_s": 20.0})
        await lab.collect(f"{server.origin}/")
        with pytest.raises(asyncio.TimeoutError):
            await asyncio.wait_for(lab.runner().run(), 0.5)
        assert lab.rows(server.origin) == {
            "icon": (1, "stopped", "probe_deadline"), "notfound": (0, "skipped", "probe_deadline")}
        assert lab.rows("*") == {"dns": (0, "skipped", "probe_deadline")}
        restored = ServerInfoState(lab.state.config)
        restored.restore(json.loads(json.dumps(lab.state.to_state())))
        assert restored.probed == lab.state.probed
        runner = lab.runner()
        assert runner.pending(server.origin, ["icon", "notfound"]) == ["icon", "notfound"]
        probe = OriginProbe(runner, server.origin, HostPace(), ["icon", "notfound"])
        assert sum(probe.budget.granted.values()) + probe.budget.pool == 39  # the lost request counts


@pytest.mark.parametrize("change", [
    {"requests": -1}, {"requests": True}, {"outcome": "done"}, {"reason_code": "because"}, {"more": 1},
])
def test_a_damaged_ledger_is_dropped(change: dict[str, Any]) -> None:
    lab = Lab(["icon"])
    lab.state.probed["http://localhost:9"] = {"icon": {"requests": 1, "outcome": "completed", "reason_code": None}}
    stored = json.loads(json.dumps(lab.state.to_state()))
    stored["probed"]["http://localhost:9"]["icon"].update(change)
    restored = ServerInfoState(lab.state.config)
    restored.restore(stored)
    assert not restored.probed


# --- one scan of several targets ------------------------------------------------------------------


async def test_targets_with_one_origin_share_its_probes(monkeypatch: pytest.MonkeyPatch) -> None:
    no_waiting(monkeypatch)
    async with FakeServer(ok) as server:
        cache = ServerProbeCache()
        labs = [Lab(["notfound", "methods"]) for _ in range(3)]
        stranger = Lab(["notfound", "methods"], scope=ScopePolicy(ScopeConfig(allowed_domains=["elsewhere.example"])))
        for lab in labs:
            await lab.collect(f"{server.origin}/")
        stranger.state.facts.host(server.origin).responses["200"] = 1  # type: ignore[union-attr]
        reports = await asyncio.gather(*(lab.run(cache=cache) for lab in (*labs, stranger)))
        alone = len(server.asked)
        dumps = [report.model_dump(mode="json") for report in reports[:3]]
        assert dumps[0] == dumps[1] == dumps[2] and dumps[0]["counts"]["probe_requests"] == alone
        assert not stranger.state.probed  # its scope does not hold the host, so it is told nothing
        for asked in server.asked:
            assert asked.path != "/"


async def test_another_target_takes_over_from_one_that_ends() -> None:
    cache, started = ServerProbeCache(), asyncio.Event()

    async def never() -> Any:
        started.set()
        await asyncio.sleep(60)

    async def quick() -> str:
        return "found"

    owner = asyncio.ensure_future(cache.run_once("origin", never))
    await started.wait()
    waiting = asyncio.ensure_future(cache.run_once("origin", quick))
    await asyncio.sleep(0)
    owner.cancel()
    assert await waiting == ("found", True)
    assert await cache.run_once("origin", never) == ("found", False)
    with pytest.raises(asyncio.CancelledError):
        await owner
    assert issubclass(ProbeOwnerGone, Exception)


# --- the report does not depend on chance -----------------------------------------------------------


async def test_the_report_is_the_same_whatever_was_random(monkeypatch: pytest.MonkeyPatch) -> None:
    no_waiting(monkeypatch)
    echo: Callable[[Any], bytes] = lambda asked: reply(  # noqa: E731
        404, f"<html><title>404 Not Found</title><body>Cannot GET {asked.target}</body></html>", phrase="Not Found")
    async with FakeServer(echo) as one, FakeServer(echo) as two:
        dumps = []
        for order in ((one, two), (two, one)):
            lab = Lab(["notfound", "methods", "rawhttp", "waf"], scope=ScopePolicy(
                ScopeConfig(allowed_domains=["localhost", "127.0.0.1"])))
            for server in order:
                await lab.collect(f"{server.origin.replace('localhost', '127.0.0.1') if server is two else server.origin}/")
            dumps.append((await lab.run()).model_dump_json())
        assert dumps[0] == dumps[1]
        assert "<random>" in dumps[0]


# --- raw requests ---------------------------------------------------------------------------------


@pytest.mark.parametrize("line", [
    {"path": "/a b"}, {"path": "/a\r\nX: 1"}, {"path": "a"}, {"path": "/ü"}, {"method": "get"}, {"version": "HTTP/11"},
    {"host_header": "a\r\nX: 1"}, {"host_header": ""},
])
def test_nothing_can_be_smuggled_into_a_request_written_by_hand(line: dict[str, Any]) -> None:
    host, path = line.pop("host_header", "localhost"), line.pop("path", "/x")
    with pytest.raises(ValueError):
        transport.raw_request(host, path, user_agent="ua", **line)


def test_a_strange_user_agent_is_replaced() -> None:
    assert b"\r\nUser-Agent: bundleInspector\r\n" in transport.raw_request("localhost", "/x", user_agent="a\r\nb: c")


def test_the_code_needs_nothing_newer_than_python_3_10() -> None:
    import ast

    folder = Path(plan.__file__).parent
    for path in sorted([*folder.glob("*.py"), *folder.parent.glob("*.py")]):
        text = path.read_text(encoding="utf-8")
        ast.parse(text, feature_version=(3, 10))
        assert "asyncio.timeout" not in text and "TaskGroup" not in text, path.name


def test_the_probe_modules_are_not_loaded_without_probes() -> None:
    import subprocess
    import sys

    code = ("import sys, bundleInspector.cli, bundleInspector.core.multi_target;"
            "print([name for name in sys.modules if 'server_info.probes' in name])")
    done = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, timeout=120, check=True)
    assert done.stdout.strip() == "[]"
