"""A rejected `--config` file or option value is a usage error that names it, not a traceback."""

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


@pytest.mark.parametrize(
    ("option", "value", "message"),
    [
        ("--depth", "-1", "max_depth must be >= 0, got -1"),
        ("--max-pages", "-1", "max_pages must be >= 0, got -1"),
        ("--max-js-files", "-1", "max_js_files must be >= 0, got -1"),
        ("--max-routes", "-1", "max_route_exploration must be >= 0, got -1"),
        ("--max-asset-size", "-1", "-1 is not in the range 0<=x<=64"),
        ("--max-asset-size", "65", "65 is not in the range 0<=x<=64"),
        ("--rate-limit", "-1", "rate_limit must be finite and >= 0, got -1.0"),
        ("--rate-limit", "nan", "rate_limit must be finite and >= 0, got nan"),
        ("--job-id", "../x", "job_id must be a lowercase portable identifier"),
        ("--scope", "", "invalid domain pattern in allowed_domains"),
        ("--config", ".", "is a directory"),
        ("--headers-file", ".", "is a directory"),
        ("--cookies-file", ".", "is a directory"),
        ("--rules-file", ".", "is a directory"),
    ],
)
def test_a_rejected_scan_option_names_itself_and_the_reason(option: str, value: str, message: str) -> None:
    result = CliRunner().invoke(main, ["scan", "http://127.0.0.1:9/", "--no-headless", "--quiet", f"{option}={value}"])

    assert result.exit_code == 2, result.output
    output = " ".join(result.output.split())
    assert f"Invalid value for '{option}'" in output
    assert message in output
    assert "pydantic" not in output


def test_a_rejected_job_id_of_a_local_analysis_is_a_usage_error(tmp_path: Path) -> None:
    source = tmp_path / "app.js"
    source.write_text("1;", encoding="utf-8")

    result = CliRunner().invoke(main, ["analyze", str(source), "--quiet", "--job-id=../x"])

    assert result.exit_code == 2, result.output
    assert "Invalid value for '--job-id'" in result.output


@pytest.mark.parametrize(
    "arguments",
    [
        ["-c", "=s3cret-value"],
        ["-H", "Host: s3cret-value"],
        ["--bearer-token", "s3cret-value\n"],
        ["--basic-auth", "user:s3cret-value\n"],
    ],
)
def test_a_rejected_credential_is_not_printed(arguments: list[str]) -> None:
    result = CliRunner().invoke(main, ["scan", "http://127.0.0.1:9/", "--no-headless", "--quiet", *arguments])

    assert result.exit_code == 2, result.output
    assert "s3cret" not in result.output and "pydantic" not in result.output


def test_a_config_file_error_names_the_setting_and_not_its_value(tmp_path: Path) -> None:
    config_path = tmp_path / "bad.yml"
    config_path.write_text(
        "crawler:\n  max_pages: many\nauth:\n  bearer_token: [s3cret-value]\n", encoding="utf-8"
    )
    source = tmp_path / "app.js"
    source.write_text("1;", encoding="utf-8")

    result = CliRunner().invoke(main, ["analyze", str(source), "--quiet", "--config", str(config_path)])

    assert result.exit_code == 2, result.output
    output = " ".join(result.output.split())
    assert "crawler.max_pages: Input should be a valid integer" in output
    assert "auth.bearer_token: Input should be a valid string" in output
    assert "s3cret" not in output


@pytest.mark.parametrize(
    ("content", "message"),
    [
        (b"\xff\xfe\x00\x81", "can't decode byte 0xff"),
        (b"{", "Expecting property name"),
        (b'{"findings": 5}', "findings: Input should be a valid list"),
        (b'{"findings": [1, 2, 3, 4, 5, 6, 7]}', "and 2 more"),
    ],
)
def test_convert_names_a_file_that_is_no_report(tmp_path: Path, content: bytes, message: str) -> None:
    report = tmp_path / "report.json"
    report.write_bytes(content)

    result = CliRunner().invoke(main, ["convert", str(report), "-o", str(tmp_path / "out.html")])

    assert result.exit_code == 2, result.output
    output = " ".join(result.output.split())
    assert "Invalid value for 'REPORT_FILE'" in output and message in output
    assert not (tmp_path / "out.html").exists()


def test_a_headers_file_in_another_encoding_is_a_usage_error(tmp_path: Path) -> None:
    headers = tmp_path / "headers.txt"
    headers.write_bytes("X-Name: é".encode("latin-1"))

    result = CliRunner().invoke(
        main, ["scan", "http://127.0.0.1:9/", "--no-headless", "--quiet", "--headers-file", str(headers)]
    )

    assert result.exit_code == 2, result.output
    assert "is not UTF-8 text" in " ".join(result.output.split())
