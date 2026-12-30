"""CLI receipt isolation, privacy, and native outcome preservation."""

import asyncio
import json
from types import SimpleNamespace

import pytest
from click.testing import CliRunner

import bundleInspector.cli as cli_module
from bundleInspector.core import performance_cli
from bundleInspector.core.performance_metrics import current_collector
from bundleInspector.storage.finding_store import FindingStore
from tests.fixtures.runtime_traits import originally_raised


def test_disabled_receipt_preserves_return_and_does_not_construct_collector(monkeypatch):
    sentinel = object()

    def forbidden_collector(**kwargs):
        pytest.fail("disabled CLI must not construct a collector")

    monkeypatch.setattr(performance_cli, "PerformanceCollector", forbidden_collector)

    @performance_cli.performance_receipt_options
    def command(value):
        assert current_collector() is None
        return value

    assert command(value=sentinel, performance_telemetry="diagnostic") is sentinel
    assert current_collector() is None


def test_enabled_resume_stub_is_source_free_and_preserves_return(tmp_path):
    receipt = tmp_path / "receipt.json"
    report = SimpleNamespace(completeness=SimpleNamespace(status="complete"))
    source_canary = "PRIVATE_RECEIPT_SOURCE_CANARY_472901"

    @performance_cli.performance_receipt_options
    def completed_resume(source):
        assert source == source_canary
        assert current_collector() is not None
        performance_cli.record_analysis_terminal(report)
        return report

    assert (
        completed_resume(
            source=source_canary,
            performance_receipt=receipt,
            performance_telemetry="diagnostic",
        )
        is report
    )
    payload = receipt.read_text(encoding="utf-8")
    decoded = json.loads(payload)
    assert decoded["terminal"] == {
        "collection": None,
        "analysis": "completed",
        "publication": None,
        "output": None,
    }
    assert decoded["valid"] is False
    assert source_canary not in payload
    assert str(receipt) not in payload
    assert current_collector() is None


@pytest.mark.parametrize(
    "error",
    [
        RuntimeError("PRIVATE_EXCEPTION_CANARY_472901"),
        KeyboardInterrupt("PRIVATE_INTERRUPT_CANARY_472901"),
        SystemExit(7),
    ],
)
def test_receipt_preserves_native_exception_identity(tmp_path, error):
    receipt = tmp_path / "failed.json"

    @performance_cli.performance_receipt_options
    def command():
        raise error

    with pytest.raises(type(error)) as observed:
        command(performance_receipt=receipt)
    assert originally_raised(observed.value) is error
    payload = receipt.read_text(encoding="utf-8")
    expected_status = "cancelled" if isinstance(error, KeyboardInterrupt) else "failed"
    assert json.loads(payload)["terminal"]["analysis"] == expected_status
    assert "PRIVATE_EXCEPTION_CANARY" not in payload
    assert "PRIVATE_INTERRUPT_CANARY" not in payload
    assert current_collector() is None


@pytest.mark.parametrize("exit_code", [None, 0])
def test_successful_system_exit_is_preserved(tmp_path, exit_code):
    error = SystemExit(exit_code)

    @performance_cli.performance_receipt_options
    def command():
        raise error

    with pytest.raises(SystemExit) as observed:
        command(performance_receipt=tmp_path / "exit.json")
    assert originally_raised(observed.value) is error
    assert current_collector() is None
    decoded = json.loads((tmp_path / "exit.json").read_text(encoding="utf-8"))
    assert decoded["terminal"]["analysis"] is None


def test_receipt_does_not_overwrite_existing_file_or_change_return(tmp_path, capsys):
    receipt = tmp_path / "PRIVATE_EXISTING_PATH_CANARY.json"
    receipt.write_bytes(b"existing primary report or input")
    sentinel = object()
    command = performance_cli.performance_receipt_options(lambda: sentinel)

    assert command(performance_receipt=receipt) is sentinel
    assert receipt.read_bytes() == b"existing primary report or input"
    assert capsys.readouterr().err == "Performance receipt was not written.\n"


def test_receipt_write_failure_does_not_mask_native_exception(tmp_path, capsys):
    error = RuntimeError("PRIVATE_NATIVE_ERROR_CANARY")
    receipt = tmp_path / "PRIVATE_MISSING_PARENT_CANARY" / "receipt.json"

    @performance_cli.performance_receipt_options
    def command():
        raise error

    with pytest.raises(RuntimeError) as observed:
        command(performance_receipt=receipt)
    assert originally_raised(observed.value) is error
    assert not receipt.exists()
    assert capsys.readouterr().err == "Performance receipt was not written.\n"
    assert current_collector() is None


def test_later_failure_does_not_replace_observed_analysis_terminal(tmp_path, monkeypatch):
    observed = []
    original = performance_cli.PerformanceCollector.terminal

    def track_terminal(self, axis, status):
        observed.append((axis, status))
        return original(self, axis, status)

    monkeypatch.setattr(performance_cli.PerformanceCollector, "terminal", track_terminal)
    error = RuntimeError("output failed")

    @performance_cli.performance_receipt_options
    def command():
        performance_cli.record_analysis_terminal(
            SimpleNamespace(completeness=SimpleNamespace(status="complete"))
        )
        raise error

    with pytest.raises(RuntimeError) as caught:
        command(performance_receipt=tmp_path / "receipt.json")
    assert originally_raised(caught.value) is error
    assert observed == [("analysis", "completed")]


@pytest.mark.parametrize("analysis_completed", [False, True])
def test_translated_cancellation_keeps_command_and_analysis_truth(tmp_path, analysis_completed):
    receipt = tmp_path / "cancelled.json"
    error = SystemExit(1)

    @performance_cli.performance_receipt_options
    def command():
        if analysis_completed:
            performance_cli.set_cli_terminal("analysis", "completed")
        performance_cli.record_cli_failure("cancelled")
        raise error

    with pytest.raises(SystemExit) as observed:
        command(performance_receipt=receipt)
    assert originally_raised(observed.value) is error
    decoded = json.loads(receipt.read_text(encoding="utf-8"))
    assert decoded["terminal"]["analysis"] == ("completed" if analysis_completed else "cancelled")
    assert "command_cancelled" in decoded["incomplete_codes"]
    assert "command_failed" not in decoded["incomplete_codes"]


def test_analyze_receipt_options_are_exposed():
    result = CliRunner().invoke(cli_module.main, ["analyze", "--help"])
    assert result.exit_code == 0, result.output
    assert "--performance-receipt" in result.output
    assert "--performance-telemetry" in result.output


@pytest.mark.parametrize("parse_failure", [False, True])
def test_native_analyze_on_off_keeps_findings_and_completeness(
    tmp_path, monkeypatch, parse_failure
):
    from bundleInspector.parser.js_parser import JSParser

    source = tmp_path / "native-input.js"
    source_canary = "RECEIPT_SOURCE_CANARY_472901"
    source.write_text(f"const {source_canary} = 1;", encoding="utf-8")

    def isolated_config(_config_file):
        config = cli_module.Config()
        config.cache_dir = tmp_path / "cache"
        config.temp_dir = tmp_path / "temp"
        return config

    monkeypatch.setattr(cli_module, "_load_cli_config", isolated_config)
    if parse_failure:

        def fail_parse(*args, **kwargs):
            raise RuntimeError("PRIVATE_PARSE_FAILURE_CANARY")

        monkeypatch.setattr(JSParser, "parse", fail_parse)
    runner = CliRunner()
    outputs = []
    durable_generations = []
    original_store = FindingStore.store_checkpoint

    async def observe_store(store, checkpoint):
        result = await original_store(store, checkpoint)
        durable_generations.append(checkpoint.stage_state["local_checkpoint_generation"])
        return result

    monkeypatch.setattr(FindingStore, "store_checkpoint", observe_store)
    receipt = tmp_path / "diagnostic.performance.json"
    for enabled in (False, True):
        durable_generations.clear()
        output = tmp_path / ("enabled.json" if enabled else "disabled.json")
        arguments = [
            "analyze",
            str(source),
            "--quiet",
            "--format",
            "json",
            "--output",
            str(output),
        ]
        if enabled:
            arguments += [
                "--performance-receipt",
                str(receipt),
                "--performance-telemetry",
                "diagnostic",
            ]
        result = runner.invoke(cli_module.main, arguments)
        assert result.exit_code == 0, result.output
        outputs.append(json.loads(output.read_text(encoding="utf-8")))
        assert receipt.exists() is enabled
        assert durable_generations == list(range(1, len(durable_generations) + 1))
        assert durable_generations

    assert outputs[0]["findings"] == outputs[1]["findings"]
    assert outputs[0]["completeness"] == outputs[1]["completeness"]
    payload = receipt.read_text(encoding="utf-8")
    decoded = json.loads(payload)
    assert decoded["checkpoint_generation"] == durable_generations[-1]
    assert decoded["phases"]["checkpoint"]["completed"] == len(durable_generations)
    assert "checkpoint_unobserved" not in decoded["invalid_reasons"]
    assert decoded["terminal"]["analysis"] == ("partial" if parse_failure else "completed")
    assert decoded["terminal"]["output"] == "completed"
    assert decoded["terminal"]["collection"] == "completed"
    assert decoded["terminal"]["publication"] == "completed"
    assert decoded["valid"] is False
    asset_work = decoded["work"]["asset"]
    expected_work = {"count": 1, "bytes": len(source.read_bytes())}
    assert asset_work["admitted"] == expected_work
    terminal_status = "failed" if parse_failure else "completed"
    for status in ("completed", "partial", "failed", "cancelled", "not_started"):
        assert asset_work[status] == (
            expected_work if status == terminal_status else {"count": 0, "bytes": 0}
        )
    assert decoded["phases"]["parse"]["count"] == 1
    assert decoded["phases"]["parse"]["failed"] == int(parse_failure)
    pass_work = decoded["work"]["pass"]
    if parse_failure:
        assert all(row == {"count": None, "bytes": None} for row in pass_work.values())
    else:
        assert pass_work["admitted"] == pass_work["completed"]
        assert type(pass_work["admitted"]["count"]) is int and pass_work["admitted"]["count"] > 0
        assert type(pass_work["admitted"]["bytes"]) is int and pass_work["admitted"]["bytes"] > 0
        for status in ("partial", "failed", "cancelled", "not_started"):
            assert pass_work[status] == {"count": 0, "bytes": 0}
    if parse_failure:
        assert decoded["phases"]["ir"] is None
        assert decoded["phases"]["ast_serialize"] is None
    else:
        assert decoded["phases"]["ir"]["count"] == 1
        assert decoded["phases"]["ast_serialize"]["count"] == 1
    for key in (
        "run_id",
        "engine_revision",
        "config_fingerprint",
        "package_fingerprint",
        "environment_profile",
        "worker_policy",
        "workload_id",
        "workload_manifest_digest",
    ):
        assert decoded["metadata"][key] is not None
    # Native configuration proves resume status, without claiming cache warmth.
    assert decoded["metadata"]["cache_mode"] == "non-resume"
    assert decoded["active_span_count"] == 0
    assert "work_terminal_mismatch" not in decoded["invalid_reasons"]
    assert source_canary not in payload
    assert "PRIVATE_PARSE_FAILURE_CANARY" not in payload
    assert str(source) not in payload
    assert current_collector() is None


def test_native_local_parse_cancellation_preserves_exception_and_asset_accounting(
    tmp_path, monkeypatch
):
    from bundleInspector.parser.js_parser import JSParser

    source = tmp_path / "native-cancel.js"
    source.write_bytes(b"const PRIVATE_CANCEL_SOURCE = 1;")
    config = cli_module.Config()
    config.cache_dir = tmp_path / "cache"
    config.temp_dir = tmp_path / "temp"
    error = asyncio.CancelledError("PRIVATE_CANCEL_REASON")

    def cancel_parse(*args, **kwargs):
        raise error

    monkeypatch.setattr(JSParser, "parse", cancel_parse)

    @performance_cli.performance_receipt_options
    def command():
        return asyncio.run(
            cli_module._run_local_analysis(
                paths=[str(source)],
                recursive=False,
                include_json=False,
                verbose=False,
                quiet=True,
                config=config,
            )
        )

    receipt = tmp_path / "cancelled.performance.json"
    with pytest.raises(asyncio.CancelledError) as observed:
        command(performance_receipt=receipt)
    assert originally_raised(observed.value) is error
    payload = receipt.read_text(encoding="utf-8")
    decoded = json.loads(payload)
    expected_work = {"count": 1, "bytes": len(source.read_bytes())}
    assert decoded["work"]["asset"]["admitted"] == expected_work
    assert decoded["work"]["asset"]["cancelled"] == expected_work
    assert decoded["work"]["asset"]["completed"] == {"count": 0, "bytes": 0}
    assert decoded["terminal"]["analysis"] == "cancelled"
    assert decoded["terminal"]["collection"] == "completed"
    assert decoded["terminal"]["publication"] is None
    assert decoded["phases"]["parse"]["cancelled"] == 1
    assert decoded["active_span_count"] == 0
    assert "command_cancelled" in decoded["incomplete_codes"]
    assert "command_failed" not in decoded["incomplete_codes"]
    assert "PRIVATE_CANCEL_SOURCE" not in payload
    assert "PRIVATE_CANCEL_REASON" not in payload
    assert str(source) not in payload
    assert current_collector() is None


def _checkpoint_case(tmp_path):
    source = tmp_path / "checkpoint-input.js"
    source.write_bytes(b"const PRIVATE_CHECKPOINT_SOURCE = 1;")
    config = cli_module.Config()
    config.cache_dir = tmp_path / "cache"
    config.temp_dir = tmp_path / "temp"
    config.job_id = "checkpoint-observation-case"

    @performance_cli.performance_receipt_options
    def command():
        return asyncio.run(
            cli_module._run_local_analysis(
                paths=[str(source)], recursive=False, include_json=False,
                verbose=False, quiet=True, config=config,
            )
        )

    return command, config


@pytest.mark.parametrize("fail_at", [1, 2])
@pytest.mark.parametrize("cancelled", [False, True])
def test_native_checkpoint_failure_does_not_advance_durable_generation(
    tmp_path, monkeypatch, fail_at, cancelled
):
    command, config = _checkpoint_case(tmp_path)
    original = FindingStore.store_checkpoint
    error = asyncio.CancelledError("PRIVATE_WRITE_ERROR") if cancelled else OSError("PRIVATE_WRITE_ERROR")
    attempts, committed = [], []

    async def failing_store(store, checkpoint):
        generation = checkpoint.stage_state["local_checkpoint_generation"]
        attempts.append(generation)
        if len(attempts) == fail_at:
            raise error
        result = await original(store, checkpoint)
        committed.append(generation)
        return result

    monkeypatch.setattr(FindingStore, "store_checkpoint", failing_store)
    receipt_path = tmp_path / "failed-checkpoint.json"
    if cancelled:
        with pytest.raises(type(error)) as caught:
            command(performance_receipt=receipt_path)
        assert originally_raised(caught.value) is error
        assert attempts == list(range(1, fail_at + 1))
        assert committed == list(range(1, fail_at))
    else:
        # FIX-R4T2 (R4-01 c): a failed write no longer ends the analysis. It is disclosed once
        # with the primary error identity, the failed generation is never committed (the next
        # write reuses its number, so committed generations stay contiguous), and the receipt
        # records only stored writes.
        report = command(performance_receipt=receipt_path)
        losses = [
            issue for issue in report.completeness.issues
            if issue.code == "checkpoint_persistence_failed"
        ]
        assert [(issue.affected_count, issue.details["error_type"]) for issue in losses] == [
            (1, type(error).__name__),
        ]
        assert attempts[:fail_at] == list(range(1, fail_at + 1))
        assert len(attempts) == len(committed) + 1
        assert committed == list(range(1, len(committed) + 1))
        if len(attempts) > fail_at:
            assert attempts[fail_at] == fail_at
    receipt = json.loads(receipt_path.read_text(encoding="utf-8"))
    assert receipt["checkpoint_generation"] == (committed[-1] if committed else None)
    assert receipt["phases"]["checkpoint"]["completed"] == len(committed)
    assert receipt["phases"]["checkpoint"]["cancelled" if cancelled else "failed"] == 1
    assert receipt["active_span_count"] == 0
    stored = asyncio.run(
        FindingStore(config.cache_dir / config.job_id).get_checkpoint()
    )
    assert (stored.stage_state["local_checkpoint_generation"] if stored else None) == (
        receipt["checkpoint_generation"]
    )
    assert "PRIVATE_" not in json.dumps(receipt)


@pytest.mark.parametrize("stored_generation", [41, None, True, 0, -1, "7"])
def test_native_resume_preserves_known_generation_and_keeps_legacy_unknown(
    tmp_path, monkeypatch, stored_generation
):
    from bundleInspector.parser.js_parser import JSParser

    command, config = _checkpoint_case(tmp_path)
    error = asyncio.CancelledError()

    def interrupt_parse(*args, **kwargs):
        raise error

    # Leave a real authenticated normalization checkpoint, without a reusable report.
    with monkeypatch.context() as interrupted:
        interrupted.setattr(JSParser, "parse", interrupt_parse)
        with pytest.raises(asyncio.CancelledError):
            command()

    store = FindingStore(config.cache_dir / config.job_id)
    checkpoint = asyncio.run(store.get_checkpoint())
    assert checkpoint is not None
    if stored_generation is None:
        checkpoint.stage_state.pop("local_checkpoint_generation")
    else:
        checkpoint.stage_state["local_checkpoint_generation"] = stored_generation
    asyncio.run(store.store_checkpoint(checkpoint))

    committed = []
    original = FindingStore.store_checkpoint

    async def observed_store(store, checkpoint):
        result = await original(store, checkpoint)
        committed.append(checkpoint.stage_state["local_checkpoint_generation"])
        return result

    monkeypatch.setattr(FindingStore, "store_checkpoint", observed_store)
    config.resume = True
    receipt_path = tmp_path / "resumed-checkpoint.json"
    report = command(performance_receipt=receipt_path)
    assert report.completeness.status.value == "complete"
    receipt = json.loads(receipt_path.read_text(encoding="utf-8"))
    assert committed
    if stored_generation == 41:
        assert committed == list(range(42, 42 + len(committed)))
        assert receipt["checkpoint_generation"] == committed[-1]
        assert "checkpoint_unobserved" not in receipt["invalid_reasons"]
    else:
        assert all(generation is None for generation in committed)
        assert receipt["checkpoint_generation"] is None
        assert "checkpoint_unobserved" in receipt["invalid_reasons"]
    assert receipt["phases"]["checkpoint"]["completed"] == len(committed)
    assert receipt["active_span_count"] == 0
    assert "PRIVATE_" not in json.dumps(receipt)
