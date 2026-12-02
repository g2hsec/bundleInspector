"""WP-I I-07: release evidence admits WP-G's optional configuration keys.

``Config.to_dict()`` serializes ``crawler.route_param_placeholder``, ``crawler.probe_chunk_directories``
and ``parser.probe_sourcemaps`` only when they differ from their defaults (the pinned default document
stays byte-identical). A release plan whose resolved configuration sets one of them must bind exactly
like any other resolved configuration instead of failing closed as incomplete, while an explicitly
supplied default, an unknown key or a missing required key still fails closed.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from bundleInspector.config import Config
from bundleInspector.core.resume_policy import _hash_resume_payload
from bundleInspector.validation import release_evidence as release
from tests.test_validation.test_release_evidence import plan, source, wheel


def _inputs(tmp_path: Path) -> dict[str, Path]:
    artifact = wheel(tmp_path)
    root = source(tmp_path, artifact)
    plan_path = plan(tmp_path, artifact)
    return {"wheel": artifact, "source_root": root, "plan_path": plan_path}


def _write(path: Path, value: dict[str, Any]) -> str:
    path.write_text(json.dumps(value), encoding="utf-8")
    return release.file_sha256(path)


def _bind(tmp_path: Path, config: dict[str, Any]) -> None:
    """Re-bind the fixture plan and runtime receipt to ``config`` exactly as a producer would."""
    value = release.read_json(tmp_path / "plan.json")
    runtime = release.read_json(tmp_path / "runtime.json")
    semantic = _hash_resume_payload(config)
    entry = value["configurations"][0]
    entry["semantic_config_sha256"] = semantic
    runtime["metadata"]["config_fingerprint"] = semantic
    entry["resolved_config"]["sha256"] = _write(tmp_path / "resolved.json", config)
    entry["runtime_receipt"]["sha256"] = _write(tmp_path / "runtime.json", runtime)
    _write(tmp_path / "plan.json", value)


def _resolved(**sections: dict[str, Any]) -> dict[str, Any]:
    config = Config(job_id="release-fixture", **sections)
    return config.to_dict()


def _with_fixture_performance(config: dict[str, Any], tmp_path: Path) -> dict[str, Any]:
    # The fixture plan's cache dir and declared features (isolated executor + parse cache).
    fixture = release.read_json(tmp_path / "resolved.json")
    config["cache_dir"] = fixture["cache_dir"]
    config["temp_dir"] = fixture["temp_dir"]
    config["performance"] = fixture["performance"]
    return config


@pytest.mark.parametrize(
    "sections,expected",
    [
        (
            {"crawler": {"route_param_placeholder": "1"}},
            {"crawler": {"route_param_placeholder": "1"}},
        ),
        (
            {"crawler": {"probe_chunk_directories": False}},
            {"crawler": {"probe_chunk_directories": False}},
        ),
        (
            {"parser": {"probe_sourcemaps": False}},
            {"parser": {"probe_sourcemaps": False}},
        ),
        (
            {
                "crawler": {"route_param_placeholder": "sample-id", "probe_chunk_directories": False},
                "parser": {"probe_sourcemaps": False},
            },
            {
                "crawler": {"route_param_placeholder": "sample-id", "probe_chunk_directories": False},
                "parser": {"probe_sourcemaps": False},
            },
        ),
    ],
)
def test_non_default_optional_keys_bind_like_any_resolved_configuration(
    tmp_path: Path,
    sections: dict[str, dict[str, Any]],
    expected: dict[str, dict[str, Any]],
) -> None:
    inputs = _inputs(tmp_path)
    config = _with_fixture_performance(_resolved(**sections), tmp_path)
    for section, values in expected.items():
        for key, value in values.items():
            assert config[section][key] == value  # serialized only because it is non-default
    _bind(tmp_path, config)

    receipt = release.assemble_release_receipt(**inputs)

    bound = receipt["configurations"][0]
    assert bound["semantic_config_sha256"] == _hash_resume_payload(config)
    assert bound["resolved_config_sha256"] == release.file_sha256(tmp_path / "resolved.json")
    assert bound["configured_features"] == ["isolated_executor", "parse_cache"]
    rendered = json.dumps(receipt)
    assert "sample-id" not in rendered


def test_default_document_still_omits_the_optional_keys(tmp_path: Path) -> None:
    config = Config(job_id="release-fixture").to_dict()

    assert "route_param_placeholder" not in config["crawler"]
    assert "probe_chunk_directories" not in config["crawler"]
    assert "probe_sourcemaps" not in config["parser"]


@pytest.mark.parametrize(
    "section,key,value",
    [
        ("crawler", "route_param_placeholder", None),
        ("crawler", "probe_chunk_directories", True),
        ("parser", "probe_sourcemaps", True),
    ],
)
def test_explicit_default_value_is_not_a_resolved_configuration(
    tmp_path: Path, section: str, key: str, value: object,
) -> None:
    """A default is never serialized by the native runtime, so a plan cannot claim it."""
    inputs = _inputs(tmp_path)
    config = release.read_json(tmp_path / "resolved.json")
    config[section][key] = value
    _bind(tmp_path, config)

    with pytest.raises(release.ReleaseEvidenceError, match="invalid_resolved_configuration"):
        release.assemble_release_receipt(**inputs)


@pytest.mark.parametrize(
    "mutation",
    ["unknown_crawler_key", "unknown_parser_key", "optional_key_in_wrong_section", "missing_required"],
)
def test_the_admitted_superset_stays_closed(tmp_path: Path, mutation: str) -> None:
    inputs = _inputs(tmp_path)
    config = release.read_json(tmp_path / "resolved.json")
    if mutation == "unknown_crawler_key":
        config["crawler"]["probe_everything"] = False
    elif mutation == "unknown_parser_key":
        config["parser"]["probe_chunks"] = False
    elif mutation == "optional_key_in_wrong_section":
        config["rules"]["probe_sourcemaps"] = False
    else:
        del config["crawler"]["explore_routes"]
    _bind(tmp_path, config)

    with pytest.raises(release.ReleaseEvidenceError, match="resolved_configuration_incomplete"):
        release.assemble_release_receipt(**inputs)
