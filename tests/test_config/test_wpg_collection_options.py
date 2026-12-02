"""WP-G: collection options added for COL-03/COL-04/COL-05 and their serialized contract."""

from __future__ import annotations

from pathlib import Path

import pytest
from pydantic import ValidationError

from bundleInspector.config import Config, CrawlerConfig, ParserConfig
from bundleInspector.core.resume_policy import (
    build_local_resume_signature,
    build_remote_resume_signature,
)

REPO_ROOT = Path(__file__).resolve().parents[2]
NEW_CRAWLER_OPTIONS = {"route_param_placeholder", "probe_chunk_directories"}
NEW_PARSER_OPTIONS = {"probe_sourcemaps"}


def test_new_collection_options_have_safe_documented_defaults() -> None:
    config = Config()

    assert config.parser.probe_sourcemaps is True
    assert config.crawler.probe_chunk_directories is True
    assert config.crawler.route_param_placeholder is None
    # Pre-existing safety defaults are untouched.
    assert config.crawler.interactive_clicking is False
    assert config.crawler.block_state_changing_requests is True
    assert config.scope.allow_private_ips is False


def test_default_serialization_keeps_the_pinned_configuration_shape() -> None:
    """Default documents must not grow keys: fingerprints and release evidence pin the shape."""
    document = Config().to_dict()

    assert not NEW_CRAWLER_OPTIONS & set(document["crawler"])
    assert not NEW_PARSER_OPTIONS & set(document["parser"])
    assert not NEW_CRAWLER_OPTIONS & set(CrawlerConfig().model_dump())
    assert not NEW_PARSER_OPTIONS & set(ParserConfig().model_dump(mode="json"))
    assert "probe_sourcemaps" not in Config().model_dump_json()


def test_non_default_options_are_serialized_and_round_trip() -> None:
    config = Config.model_validate(
        {
            "crawler": {"probe_chunk_directories": False, "route_param_placeholder": "1"},
            "parser": {"probe_sourcemaps": False},
        }
    )
    document = config.to_dict()

    assert document["crawler"]["probe_chunk_directories"] is False
    assert document["crawler"]["route_param_placeholder"] == "1"
    assert document["parser"]["probe_sourcemaps"] is False
    restored = Config.model_validate(document)
    assert restored == config
    assert restored.crawler.route_param_placeholder == "1"
    # The report-facing document is the same serialization.
    assert config.to_report_dict() == document


def test_assignment_is_validated_and_reflected_in_serialization() -> None:
    config = Config()
    config.parser.probe_sourcemaps = False
    config.crawler.probe_chunk_directories = False

    assert config.to_dict()["parser"]["probe_sourcemaps"] is False
    assert config.to_dict()["crawler"]["probe_chunk_directories"] is False
    with pytest.raises(ValidationError):
        config.crawler.route_param_placeholder = "../escape"
    config.parser.probe_sourcemaps = True
    assert "probe_sourcemaps" not in config.to_dict()["parser"]


@pytest.mark.parametrize("value", ["1", "sample", "a.b-c_d~e", "x" * 64])
def test_route_param_placeholder_accepts_one_safe_segment(value: str) -> None:
    assert CrawlerConfig(route_param_placeholder=value).route_param_placeholder == value


@pytest.mark.parametrize(
    "value",
    ["", ".", "..", "a/b", "a\\b", "sp ace", ":id", "[id]", "*", "%2e%2e", "a?b", "a#b", "x" * 65],
)
def test_route_param_placeholder_rejects_unsafe_values(value: str) -> None:
    with pytest.raises(ValidationError):
        CrawlerConfig(route_param_placeholder=value)


@pytest.mark.parametrize(
    "document",
    [
        {"parser": {"probe_sourcemaps": "yes please"}},
        {"crawler": {"probe_chunk_directories": 3}},
        {"crawler": {"route_param_placeholder": 7}},
        {"crawler": {"probe_chunk_dirs": True}},
        {"parser": {"probe_source_maps": True}},
    ],
)
def test_invalid_or_misspelled_options_fail_closed(document: dict) -> None:
    with pytest.raises(ValidationError):
        Config.model_validate(document)


def test_resume_signature_covers_changed_collection_options() -> None:
    baseline = build_remote_resume_signature(Config())

    assert build_remote_resume_signature(Config()) == baseline
    for document in (
        {"parser": {"probe_sourcemaps": False}},
        {"crawler": {"probe_chunk_directories": False}},
        {"crawler": {"route_param_placeholder": "1"}},
    ):
        assert build_remote_resume_signature(Config.model_validate(document)) != baseline
    local = build_local_resume_signature(Config(), recursive=False, include_json=False)
    changed = Config.model_validate({"parser": {"probe_sourcemaps": False}})
    assert build_local_resume_signature(changed, recursive=False, include_json=False) != local


@pytest.mark.parametrize(
    ("profile", "probe_sourcemaps", "probe_chunk_directories"),
    [
        ("ultra-safe.yml", False, False),
        ("conservative.yml", False, False),
        ("fast.yml", True, True),
        ("standard.yml", True, True),
        ("deep.yml", True, True),
    ],
)
def test_shipped_scan_profiles_pin_probe_policy(
    profile: str,
    probe_sourcemaps: bool,
    probe_chunk_directories: bool,
) -> None:
    config = Config.from_file(REPO_ROOT / "examples" / "scan-profiles" / profile)

    assert config.parser.probe_sourcemaps is probe_sourcemaps
    assert config.crawler.probe_chunk_directories is probe_chunk_directories
    assert config.crawler.route_param_placeholder is None
    assert config.crawler.interactive_clicking is False
    assert config.crawler.block_state_changing_requests is True


def test_reference_configuration_documents_every_new_option() -> None:
    path = REPO_ROOT / "examples" / "yaml-configs" / "default.yml"
    text = path.read_text(encoding="utf-8")
    config = Config.from_file(path)

    for option in sorted(NEW_CRAWLER_OPTIONS | NEW_PARSER_OPTIONS):
        assert f"  {option}:" in text
    assert config.parser.probe_sourcemaps is True
    assert config.crawler.probe_chunk_directories is True
    assert config.crawler.route_param_placeholder is None
