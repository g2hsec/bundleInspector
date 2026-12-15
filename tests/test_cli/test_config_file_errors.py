"""An invalid `--config` file or credential flag is a usage error that names it, not a traceback."""

from __future__ import annotations

from pathlib import Path

import pytest
from click.testing import CliRunner

from bundleInspector.cli import main


@pytest.mark.parametrize(
    ("name", "content", "message"),
    [
        # Several cookies pasted into one entry: the browser refuses such a value.
        (
            "cookies.yml",
            'auth:\n  cookies:\n    session: "abc123; csrftoken=xyz"\n',
            "give each cookie separately",
        ),
        ("host.yml", "auth:\n  headers:\n    Host: other.example\n", "Transport-controlled header"),
        ("broken.json", '{"auth": ', "broken.json"),
        ("broken.yml", "auth: [unclosed\n", "broken.yml"),
    ],
)
def test_an_invalid_config_file_is_reported_as_a_usage_error(
    tmp_path: Path, name: str, content: str, message: str
) -> None:
    config_path = tmp_path / name
    config_path.write_text(content, encoding="utf-8")
    source = tmp_path / "app.js"
    source.write_text('fetch("/api/x");\n', encoding="utf-8")

    result = CliRunner().invoke(
        main, ["analyze", str(source), "--config", str(config_path), "--quiet"]
    )

    assert result.exit_code == 2, result.output
    assert "Invalid value for '--config'" in result.output
    assert message in result.output
    assert "Traceback" not in result.output


@pytest.mark.parametrize(
    ("arguments", "option", "message"),
    [
        (["-c", "=x"], "'--cookie'", "Empty cookie name"),
        # `;` splits one flag into cookies, so a nameless pair among them is caught the same way.
        (["-c", "session=abc123; =x"], "'--cookie'", "Empty cookie name"),
        (["-H", "Host: other.example"], "'--header'", "Transport-controlled header"),
        (["--bearer-token", "abc\ndef"], "'--bearer-token'", "Invalid characters in bearer token"),
        (["--basic-auth", "user:pa\nss"], "'--basic-auth'", "Invalid characters in basic auth"),
    ],
)
def test_an_invalid_credential_flag_is_reported_as_a_usage_error(
    arguments: list[str], option: str, message: str
) -> None:
    # Rejected while the configuration is built, before any request: port 9 is never contacted.
    result = CliRunner().invoke(
        main, ["scan", "http://127.0.0.1:9/", "--no-headless", "--quiet", *arguments]
    )

    assert result.exit_code == 2, result.output
    assert f"Invalid value for {option}" in result.output
    assert message in result.output
    assert "Traceback" not in result.output
