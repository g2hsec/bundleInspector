"""One native local command through the actual supervisor and isolated pipeline."""

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from tests.fixtures.fake_secrets import FAKE_STRIPE_LIVE


@pytest.mark.skipif(os.name != "nt", reason="Windows command envelope")
def test_bounded_local_command_preserves_output_and_stable_job_identity(tmp_path):
    source = tmp_path / "input.js"
    source.write_text("const apiKey = '" + FAKE_STRIPE_LIVE + "';", encoding="utf-8")
    config = tmp_path / "config.json"
    config.write_text(json.dumps({
        "cache_dir": str(tmp_path / "cache"),
        "performance": {
            "execution": "isolated", "workers": 1, "worker_memory_limit_mib": 512,
        },
    }), encoding="utf-8")
    status, output = tmp_path / "status.json", tmp_path / "report.json"
    environment = os.environ.copy()
    project = Path(__file__).resolve().parents[2]
    environment["PYTHONPATH"] = os.pathsep.join(filter(None, (
        str(project / "src"), environment.get("PYTHONPATH"),
    )))
    result = subprocess.run(
        [sys.executable, "-m", "bundleInspector", "bounded",
         "--memory-limit-mib", "2048", "--job-id", "bounded-native",
         "--status", str(status), "--", "analyze", str(source),
         "--config", str(config), "--format", "json", "--output", str(output), "--quiet"],
        cwd=tmp_path, env=environment, capture_output=True, text=True,
        encoding="utf-8", timeout=40, creationflags=subprocess.CREATE_NO_WINDOW,
    )
    assert result.returncode == 0, result.stderr
    receipt = json.loads(status.read_text(encoding="utf-8"))
    assert receipt["status"] == "process_exited"
    assert receipt["exit_code"] == 0 and receipt["code"] is None
    assert receipt["job_id"] == "bounded-native" and receipt["command"] == "analyze"
    assert receipt["cleanup_confirmed"] is True
    assert receipt["child_pid"] > 0
    assert 0 < receipt["peak_committed_bytes"] < receipt["memory_limit_bytes"]
    rendered = output.read_text(encoding="utf-8")
    assert FAKE_STRIPE_LIVE in rendered
    document = json.loads(rendered)
    assert document["job_id"] == "bounded-native"
    assert document["findings"]
    assert (tmp_path / "cache" / "bounded-native").is_dir()
    assert FAKE_STRIPE_LIVE not in json.dumps(receipt)
    assert str(source) not in json.dumps(receipt)
