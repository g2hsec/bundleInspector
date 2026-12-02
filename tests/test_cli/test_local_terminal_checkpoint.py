"""Native local publication starts only after final analysis is durably checkpointed."""

from __future__ import annotations

import asyncio

import httpx
import pytest

import bundleInspector.cli as cli
from bundleInspector.config import Config
from bundleInspector.core.terminal_analysis import reconstruct_terminal_report
from bundleInspector.storage.checkpoint_snapshot import load_authenticated_checkpoint
from bundleInspector.storage.finding_store import FindingStore
from tests.fixtures.fake_secrets import FAKE_STRIPE_LIVE


@pytest.fixture(autouse=True)
def offline(monkeypatch):
    def forbidden(*_args, **_kwargs):
        pytest.fail("local terminal checkpoint fixtures must not use the network")

    monkeypatch.setattr(httpx.AsyncClient, "send", forbidden)
    monkeypatch.setattr(httpx.Client, "send", forbidden)


def _case(tmp_path, *, partial=False):
    # Reverse lexical input order and identical bytes exercise the final ordered
    # path projection, which differs from the one-asset analysis inventory.
    paths = [tmp_path / "z.js", tmp_path / "a.js"]
    source = (
        f'const apiKey="{FAKE_STRIPE_LIVE}";\nfetch("/terminal-checkpoint", {{method: "POST"}});\n'
    )
    if partial:
        source += "//# sourceMappingURL=missing.js.map\n"
    for path in paths:
        path.write_text(source, encoding="utf-8")
    config = Config(
        cache_dir=tmp_path / "cache",
        temp_dir=tmp_path / "temp",
        job_id="local-terminal-checkpoint",
        performance={"execution": "legacy"},
    )
    config.parser.resolve_sourcemaps = True
    return paths, config


async def _run(paths, config):
    return await cli._run_local_analysis(
        paths=[str(path) for path in paths],
        recursive=False,
        include_json=False,
        verbose=False,
        quiet=True,
        config=config,
    )


def _body_free_projection(report):
    return report.model_dump(
        mode="json",
        exclude_computed_fields=True,
        exclude={"assets": {"__all__": {"content", "sourcemap_content"}}},
    )


@pytest.mark.parametrize(
    "failure_kind,partial",
    [("generic", False), ("strict", False), ("cancelled", False), ("generic", True)],
)
async def test_final_checkpoint_precedes_publication_and_survives_its_failure(
    tmp_path,
    monkeypatch,
    failure_kind,
    partial,
):
    paths, config = _case(tmp_path, partial=partial)
    error_type = {
        "generic": RuntimeError,
        "strict": cli.UnsafePathError,
        "cancelled": asyncio.CancelledError,
    }[failure_kind]
    error = error_type("fixture publication failure after terminal checkpoint")
    native_checkpoint_write = FindingStore.store_checkpoint
    checkpoints = []
    observed = []

    async def checkpoint_write(store, checkpoint):
        path = await native_checkpoint_write(store, checkpoint)
        # Observe actual sealed readback, not just the model handed to storage.
        restored = await store.get_checkpoint()
        checkpoints.append(restored)
        return path

    async def fail_report_store(store, report, **_kwargs):
        snapshot = await load_authenticated_checkpoint(config.cache_dir, report.job_id)
        observed.append((snapshot, _body_free_projection(report)))
        raise error

    monkeypatch.setattr(FindingStore, "store_checkpoint", checkpoint_write)
    monkeypatch.setattr(FindingStore, "store_report", fail_report_store)
    if failure_kind == "generic":
        returned = await _run(paths, config)
        assert not cli.is_canonical_report(returned)
    else:
        with pytest.raises(error_type) as caught:
            await _run(paths, config)
        assert caught.value is error

    assert len(observed) == 1
    snapshot, before_publication = observed[0]
    snapshot.validate_contents()
    checkpoint = snapshot.checkpoint
    terminal = checkpoint.terminal_analysis_snapshot
    assert terminal is not None
    assert checkpoint.schema_version == 2 and checkpoint.stage == "analyze"
    assert terminal.report_id == before_publication["id"]
    assert terminal.report_config["report_finalization"]["state"] == "canonical"
    assert terminal.report_completed_at is not None
    assert terminal.findings
    assert {finding.extracted_value for finding in terminal.findings} >= {"/terminal-checkpoint"}
    assert _body_free_projection(reconstruct_terminal_report(terminal)) == before_publication

    expected_urls = sorted(path.as_uri() for path in paths)
    assert [asset.url for asset in terminal.assets] == expected_urls
    assert len({asset.id for asset in terminal.assets}) == 2
    assert len({asset.content_hash for asset in terminal.assets}) == 1
    assert [asset.provenance[0].url for asset in terminal.assets] == expected_urls
    assert all(
        asset.content == b"" and asset.sourcemap_content is None for asset in terminal.assets
    )
    assert checkpoint.asset_hashes == terminal.asset_hashes
    assert checkpoint.completeness == terminal.completeness
    assert terminal.completeness.status.value == ("partial" if partial else "complete")
    assert (
        "local_sourcemap_missing" in {issue.code for issue in terminal.completeness.issues}
    ) is partial

    # The added terminal generation must not change the earlier resume contract.
    ordinary = [item for item in checkpoints if item.terminal_analysis_snapshot is None]
    assert ordinary and {item.stage for item in ordinary} >= {"collect", "parse", "analyze"}
    assert all(item.schema_version == 1 for item in ordinary)
    assert all(len(item.asset_hashes) == 1 for item in ordinary)
    assert checkpoints[-1].terminal_analysis_snapshot is not None
    assert sum(item.terminal_analysis_snapshot is not None for item in checkpoints) == 1

    # The failure path may annotate the returned report as presentation-only;
    # it must leave the already authenticated final analysis generation intact.
    reopened = await load_authenticated_checkpoint(config.cache_dir, config.job_id)
    assert reopened.generation == snapshot.generation
    assert reopened.checkpoint.model_dump(mode="json") == checkpoint.model_dump(mode="json")
    assert not list((config.cache_dir / config.job_id / "reports").glob("*.json"))


async def test_failed_terminal_checkpoint_prevents_publication_and_keeps_ordinary_checkpoint(
    tmp_path,
    monkeypatch,
):
    paths, config = _case(tmp_path)
    native_checkpoint_write = FindingStore.store_checkpoint
    attempted = []
    error = OSError("fixture terminal checkpoint write failed")

    async def checkpoint_write(store, checkpoint):
        if checkpoint.terminal_analysis_snapshot is not None:
            attempted.append(checkpoint)
            raise error
        return await native_checkpoint_write(store, checkpoint)

    async def forbidden_report_store(*_args, **_kwargs):
        pytest.fail("publication began before terminal checkpoint durability")

    monkeypatch.setattr(FindingStore, "store_checkpoint", checkpoint_write)
    monkeypatch.setattr(FindingStore, "store_report", forbidden_report_store)
    # FIX-R4T (R4-01 c): the unstored terminal checkpoint no longer ends the analysis. The report is
    # still not published (`store_report` stays forbidden); it is returned presentation-only and
    # discloses both losses.
    report = await _run(paths, config)
    codes = {issue.code for issue in report.completeness.issues}
    assert {"checkpoint_persistence_failed", "report_persistence_failed"} <= codes
    assert len(attempted) == 1 and attempted[0].terminal_analysis_snapshot.findings
    persisted = await load_authenticated_checkpoint(config.cache_dir, config.job_id)
    assert persisted.checkpoint.schema_version == 1
    assert persisted.checkpoint.terminal_analysis_snapshot is None
    assert persisted.checkpoint.stage == "analyze"
    assert len(persisted.checkpoint.asset_hashes) == 1
    assert not list((config.cache_dir / config.job_id / "reports").glob("*.json"))
