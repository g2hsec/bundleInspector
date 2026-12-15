"""F01 §7: scan targets from URL arguments and targets files (text, YAML, JSON, stdin)."""

from __future__ import annotations

import io
import json
from pathlib import Path

import pytest

from bundleInspector.core.targets import (
    MAX_TARGETS_FILE_BYTES,
    MAX_TARGETS_LINE_BYTES,
    TARGET_COUNT_WARNING,
    TargetInputError,
    TargetPlan,
    build_targets,
    normalize_target_url,
    parse_targets_content,
    read_targets_file,
    target_auth_per_origin,
    target_id,
)

TAB = "\t"
_TEXT = "\n".join([
    "# targets of the engagement",
    "",
    f"https://A.example.com:443/{TAB}A main{TAB}Customer A",
    f"https://a.example.com/admin{TAB}A main{TAB}Customer A",
    "https://b.example.com/",
    "https://b.example.com/#fragment",
    "not a url",
    "",
])
_DOCUMENT = {
    "targets": [
        {"label": "A main", "group": "Customer A",
         "urls": ["https://a.example.com/", "https://a.example.com/admin"]},
        {"urls": ["https://b.example.com/", "https://b.example.com/#fragment"]},
        {"url": "not a url"},
    ]
}
_YAML = """
targets:
  - label: A main
    group: Customer A
    urls: [https://a.example.com/, https://a.example.com/admin]
  - urls:
      - https://b.example.com/
      - https://b.example.com/#fragment
  - url: not a url
"""


def _shape(plan: TargetPlan) -> list[tuple[str, str, str | None, list[str], str | None]]:
    return [
        (target.id, target.label, target.group, target.entry_urls, target.blocked_reason)
        for target in plan.targets
    ]


@pytest.mark.parametrize(
    ("name", "content"),
    [
        ("targets.txt", _TEXT),
        ("targets", _TEXT),
        ("targets.json", json.dumps(_DOCUMENT)),
        ("targets.yaml", _YAML),
        ("targets.yml", _YAML),
    ],
)
def test_every_file_format_builds_the_same_targets(tmp_path: Path, name: str, content: str) -> None:
    path = tmp_path / name
    path.write_text(content, encoding="utf-8")
    plan = build_targets([], read_targets_file(str(path)))
    a_key, b_key = "label:A main", "origin:https://b.example.com"
    assert _shape(plan) == [
        (target_id(a_key), "A main", "Customer A",
         ["https://a.example.com/", "https://a.example.com/admin"], None),
        (target_id(b_key), "b.example.com", None, ["https://b.example.com/"], None),
        (target_id("url:not a url"), "not a url", None, ["not a url"], "url_invalid"),
    ]


@pytest.mark.parametrize("content", [_TEXT, json.dumps(_DOCUMENT), _YAML])
def test_standard_input_detects_the_format(content: str) -> None:
    stdin = io.BytesIO(content.encode("utf-8"))
    plan = build_targets([], read_targets_file("-", stdin=stdin))
    assert [target.label for target in plan.targets] == ["A main", "b.example.com", "not a url"]


def test_positional_urls_come_first_and_carry_the_target_group() -> None:
    rows = parse_targets_content(b"https://b.example/\n", source="file", suffix=".txt")
    plan = build_targets(["https://a.example/"], rows, group="Group")
    assert [(target.label, target.group) for target in plan.targets] == [
        ("a.example", "Group"), ("b.example", None),
    ]


def test_ids_are_stable_and_independent_of_entry_order() -> None:
    first = build_targets(["https://a.example/x", "https://a.example/y", "https://b.example/"])
    second = build_targets(["https://b.example/", "https://a.example/y", "https://a.example/x"])
    assert {(t.key, t.id) for t in first.targets} == {(t.key, t.id) for t in second.targets}
    assert first.targets[0].entry_urls == ["https://a.example/x", "https://a.example/y"]
    assert second.targets[1].entry_urls == ["https://a.example/y", "https://a.example/x"]


def test_urls_are_normalized_before_duplicates_are_judged() -> None:
    assert normalize_target_url("HTTPS://Example.COM:443/a?q=1#top") == "https://example.com/a?q=1"
    assert normalize_target_url("http://example.com:8080") == "http://example.com:8080/"
    assert normalize_target_url("ftp://example.com/") is None
    assert normalize_target_url("example.com") is None
    plan = build_targets(["https://Example.com/", "https://example.com:443/#x"])
    assert [target.entry_urls for target in plan.targets] == [["https://example.com/"]]


def test_two_ports_of_one_host_are_two_targets_with_distinct_labels() -> None:
    # D6: local sites commonly share 127.0.0.1 and differ only by port.
    plan = build_targets(["http://127.0.0.1:18781/", "http://127.0.0.1:18782/"])
    assert [target.label for target in plan.targets] == ["127.0.0.1:18781", "127.0.0.1:18782"]
    assert [target.key for target in plan.targets] == [
        "origin:http://127.0.0.1:18781", "origin:http://127.0.0.1:18782",
    ]
    first, second = plan.targets
    assert plan.excluded_page_hosts(first) == ["127.0.0.1:18782"]
    assert plan.excluded_page_hosts(second) == ["127.0.0.1:18781"]


def test_url_mode_makes_one_target_per_url_and_keeps_shared_hosts_crawlable() -> None:
    plan = build_targets(["https://a.example/x", "https://a.example/y"], mode="url")
    assert [target.key for target in plan.targets] == [
        "url:https://a.example/x", "url:https://a.example/y",
    ]
    assert plan.uses_runner()
    # Both targets live on one host: neither excludes its own site.
    assert plan.excluded_page_hosts(plan.targets[0]) == []


def test_single_mode_never_uses_the_runner() -> None:
    plan = build_targets(["https://a.example/", "https://b.example/"], mode="single")
    assert not plan.uses_runner()
    assert plan.seed_urls == ["https://a.example/", "https://b.example/"]
    assert not build_targets(["https://a.example/", "https://a.example/b"]).uses_runner()


def test_conflicting_groups_or_auth_for_one_target_are_input_errors(tmp_path: Path) -> None:
    text = f"https://a.example/{TAB}A{TAB}one\nhttps://a.example/b{TAB}A{TAB}two\n"
    with pytest.raises(TargetInputError, match="two groups"):
        build_targets([], parse_targets_content(text.encode(), source="f", suffix=".txt"))
    document = {"targets": [
        {"label": "A", "urls": ["https://a.example/"], "auth": {"headers": {"X": "1"}}},
        {"label": "A", "urls": ["https://a.example/b"], "auth": {"headers": {"X": "2"}}},
    ]}
    with pytest.raises(TargetInputError, match="two different auth blocks"):
        build_targets([], parse_targets_content(
            json.dumps(document).encode(), source="f", suffix=".json",
        ))


@pytest.mark.parametrize(
    ("suffix", "content", "message"),
    [
        (".json", '{"targets": [{"urls": ["https://a/"], "extra": 1}]}', "unknown keys"),
        (".json", '{"targets": [{"url": "https://a/", "urls": ["https://a/"]}]}', "exactly one"),
        (".json", '{"items": []}', "exactly one key"),
        (".json", "{not json", "invalid JSON"),
        (".yaml", "targets: [unclosed", "invalid YAML"),
        (".txt", f"https://a/{TAB}l{TAB}g{TAB}x\n", "at most 3"),
        (".json", '{"targets": [{"urls": ["https://a/"], "auth": {"token": "x"}}]}', "unknown auth"),
    ],
)
def test_malformed_files_are_rejected(suffix: str, content: str, message: str) -> None:
    with pytest.raises(TargetInputError, match=message):
        parse_targets_content(content.encode(), source="targets", suffix=suffix)


def test_input_size_limits_are_input_validation(tmp_path: Path) -> None:
    with pytest.raises(TargetInputError, match="longer than"):
        parse_targets_content(b"https://a/" + b"x" * MAX_TARGETS_LINE_BYTES, source="t", suffix=".txt")
    with pytest.raises(TargetInputError, match="larger than"):
        parse_targets_content(b"#" * (MAX_TARGETS_FILE_BYTES + 1), source="t", suffix=".txt")
    with pytest.raises(TargetInputError, match="longer than"):
        build_targets(["https://a/" + "x" * MAX_TARGETS_LINE_BYTES])
    with pytest.raises(TargetInputError, match="cannot be read"):
        read_targets_file(str(tmp_path / "missing.txt"))


def test_many_targets_warn_but_are_not_capped() -> None:
    urls = [f"https://site{index}.example/" for index in range(TARGET_COUNT_WARNING + 1)]
    plan = build_targets(urls)
    assert len(plan.targets) == TARGET_COUNT_WARNING + 1
    assert plan.warnings and str(TARGET_COUNT_WARNING) in plan.warnings[0]


def test_a_targets_auth_binds_to_its_entry_origins(tmp_path: Path) -> None:
    jar = tmp_path / "jar.txt"
    jar.write_text("\n".join([
        "# Netscape HTTP Cookie File",
        TAB.join([".a.example", "TRUE", "/", "TRUE", "0", "sid", "A-SESSION"]),
        TAB.join([".b.example", "TRUE", "/", "TRUE", "0", "sid", "B-SESSION"]),
        "",
    ]), encoding="utf-8")
    document = {"targets": [{
        "label": "A",
        "urls": ["https://A.example:443/", "https://a.example:8443/"],
        "auth": {"cookies_file": "jar.txt", "headers": {"X-Tenant": "a"}},
    }]}
    path = tmp_path / "targets.json"
    path.write_text(json.dumps(document), encoding="utf-8")
    (target,) = build_targets([], read_targets_file(str(path))).targets
    per_origin = target_auth_per_origin(target)
    assert sorted(per_origin) == ["https://a.example", "https://a.example:8443"]
    assert per_origin["https://a.example"].cookies == {"sid": "A-SESSION"}
    assert per_origin["https://a.example"].headers == {"X-Tenant": "a"}


def test_a_targets_cookie_header_file_belongs_to_that_target(tmp_path: Path) -> None:
    """A bare `Cookie:` header records no host; the file is bound to this target, so its cookies
    are this target's on every entry origin (a host-attributed record and explicit cookies win)."""
    (tmp_path / "session.txt").write_text(
        "Cookie: sid=FROM-HEADER; theme=dark" + chr(10), encoding="utf-8"
    )
    (tmp_path / "mixed.txt").write_text(chr(10).join([
        "# Netscape HTTP Cookie File",
        TAB.join([".b.example", "TRUE", "/", "TRUE", "0", "sid", "B-JAR"]),
        "",
    ]), encoding="utf-8")
    document = {"targets": [
        {"label": "A", "urls": ["https://a.example/", "https://a.example:8443/"],
         "auth": {"cookies_file": "session.txt"}},
        {"label": "B", "urls": ["https://b.example/"],
         "auth": {"cookies_file": "mixed.txt", "cookies": {"theme": "light"}}},
    ]}
    path = tmp_path / "targets.json"
    path.write_text(json.dumps(document), encoding="utf-8")
    first, second = build_targets([], read_targets_file(str(path))).targets

    per_origin = target_auth_per_origin(first)
    assert sorted(per_origin) == ["https://a.example", "https://a.example:8443"]
    for entry in per_origin.values():
        assert entry.cookies == {"sid": "FROM-HEADER", "theme": "dark"}
    assert target_auth_per_origin(second)["https://b.example"].cookies == {
        "sid": "B-JAR", "theme": "light",
    }


def test_a_missing_cookies_file_is_an_input_error(tmp_path: Path) -> None:
    document = {"targets": [{"urls": ["https://a.example/"], "auth": {"cookies_file": "nope.txt"}}]}
    with pytest.raises(TargetInputError, match="does not exist"):
        parse_targets_content(
            json.dumps(document).encode(), source="t", suffix=".json", base_dir=tmp_path,
        )
