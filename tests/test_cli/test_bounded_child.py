"""Preflight must settle before analysis, including invalid or rejected startup."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from bundleInspector import bounded_child, cli, entrypoint
from bundleInspector.core import command_startup


@pytest.fixture(autouse=True)
def mock_endpoint_inheritance(monkeypatch):
    monkeypatch.setattr(command_startup, "privatize_child_endpoints", lambda *_args: None)


def test_child_waits_for_preflight_ack_before_calling_cli(monkeypatch):
    events = []
    command = ("analyze", "--job-id", "owned", "sample.js")
    payload = b"prepared-roots"

    def privatize(read_token, write_token):
        assert (read_token, write_token) == ("11", "12")
        events.append("private")

    def prepare(arguments):
        assert arguments == ("owned", "analyze", "sample.js")
        assert events == ["private"]
        events.append("prepare")
        return command, payload

    def exchange(actual, read_token, write_token):
        assert (actual, read_token, write_token) == (payload, "11", "12")
        assert events == ["private", "prepare"]
        events.append("ack")

    def analyze(*, args, prog_name):
        assert events == ["private", "prepare", "ack"]
        assert args == list(command)
        assert prog_name == "bundleInspector"
        events.append("analysis")

    monkeypatch.setattr(bounded_child, "_prepare", prepare)
    monkeypatch.setattr(command_startup, "privatize_child_endpoints", privatize)
    monkeypatch.setattr(command_startup, "exchange_preflight", exchange)
    monkeypatch.setattr(cli, "main", analyze)
    bounded_child.main(["owned", "analyze", "sample.js", "11", "12"])
    assert events == ["private", "prepare", "ack", "analysis"]


def test_endpoint_inheritance_failure_stops_before_preparation(monkeypatch):
    def reject(*_args):
        raise OSError("endpoint cannot be made private")

    def unexpected_prepare(*_args):
        pytest.fail("CLI/config must not load with inherited private endpoints")

    monkeypatch.setattr(command_startup, "privatize_child_endpoints", reject)
    monkeypatch.setattr(bounded_child, "_prepare", unexpected_prepare)
    with pytest.raises(SystemExit) as raised:
        bounded_child.main(["owned", "analyze", "sample.js", "11", "12"])
    assert raised.value.code == 1


@pytest.mark.parametrize("reject_ack", [False, True])
def test_invalid_preflight_never_runs_analysis_or_discloses_exception(monkeypatch, reject_ack):
    payloads = []

    def fail_prepare(_arguments):
        raise ValueError("sensitive-config-value")

    def exchange(payload, _read_token, _write_token):
        payloads.append(payload)
        if reject_ack:
            raise RuntimeError("sensitive-channel-value")

    def unexpected_analysis(**_kwargs):
        pytest.fail("analysis must not run after failed preflight")

    monkeypatch.setattr(bounded_child, "_prepare", fail_prepare)
    monkeypatch.setattr(command_startup, "exchange_preflight", exchange)
    monkeypatch.setattr(cli, "main", unexpected_analysis)
    with pytest.raises(SystemExit) as raised:
        bounded_child.main(["owned", "analyze", "sample.js", "11", "12"])
    assert raised.value.code == 1
    assert payloads == [b'{"schema_version":"CommandPreflight/v1","error":"command_arguments_invalid"}']


def test_rejected_valid_preflight_never_runs_analysis(monkeypatch):
    monkeypatch.setattr(bounded_child, "_prepare", lambda _args: (("analyze", "sample.js"), b"roots"))

    def reject(*_args):
        raise RuntimeError("no acknowledgement")

    def unexpected_analysis(**_kwargs):
        pytest.fail("analysis must wait for acknowledgement")

    monkeypatch.setattr(command_startup, "exchange_preflight", reject)
    monkeypatch.setattr(cli, "main", unexpected_analysis)
    with pytest.raises(SystemExit) as raised:
        bounded_child.main(["owned", "analyze", "sample.js", "11", "12"])
    assert raised.value.code == 1


def test_preflight_decoder_accepts_only_closed_cache_root_record():
    roots = ["configured-cache", "default-cache", "cwd-cache"]
    payload = json.dumps({"schema_version": "CommandPreflight/v1", "cache_roots": roots}).encode()
    assert entrypoint._decode_preflight(payload) == tuple(Path(root) for root in roots)
    with pytest.raises(ValueError, match="^command_arguments_invalid$"):
        entrypoint._decode_preflight(b'{"schema_version":"CommandPreflight/v1","error":"command_arguments_invalid"}')


@pytest.mark.parametrize("payload", [
    b'{"schema_version":"CommandPreflight/v1","cache_roots":["a","b","c"],"cache_roots":["a","b","d"]}',
    b'{"schema_version":"CommandPreflight/v1","cache_roots":["a","b","c"],"extra":true}',
    b'{"schema_version":"CommandPreflight/v1","cache_roots":["a","b"]}',
    b'{"schema_version":"CommandPreflight/v1","cache_roots":["a",true,"c"]}',
    b'{"schema_version":"CommandPreflight/v1","cache_roots":["a","","c"]}',
    b'{"schema_version":"CommandPreflight/v1","cache_roots":["a","b\\u0000c","d"]}',
    b'{"schema_version":"CommandPreflight/v1","error":"sensitive-error"}',
    b" " * (32 * 1024 + 1),
], ids=["duplicate-key", "extra-key", "missing-root", "nonstring-root", "empty-root",
        "nul-root", "unknown-error", "oversized"])
def test_preflight_decoder_rejects_ambiguous_or_unbounded_frames(payload):
    with pytest.raises(ValueError):
        entrypoint._decode_preflight(payload)
