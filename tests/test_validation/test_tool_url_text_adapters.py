"""LinkFinder text output cannot supply semantics or undo lost Unicode."""

import hashlib
import html

import pytest
from pydantic import ValidationError

from bundleInspector.validation import tool_url_text_adapters as adapters

FLAGS = {
    "schema_revision": "linkfinder-flags-v1", "input_mode": "single-local-file",
    "output": "cli", "domain": False, "burp": False, "regex": None,
}


def _adapt(output, source=b'fetch("/api/items?a=1&b=2");', **changes):
    options = {"flags": FLAGS, "source_bytes": source,
               "sources": {"source.js": hashlib.sha256(source).hexdigest()}}
    options.update(changes)
    return adapters.adapt_linkfinder_urls(output, **options)


def test_ascii_escaped_output_preserves_literal_and_unknown_request_fields():
    result = _adapt(b"/api/items?a=1&amp;b=2\r\n/api/items?a=1&amp;b=2\r\n")
    assert len(result.records) == 2  # Do not select favorable duplicate predictions.
    record = result.records[0]
    assert record.url == "/api/items?a=1&b=2"
    assert record.semantic_kind == "literal_candidate"
    assert record.method is record.query_parameters is record.body_parameters is None
    assert record.source_location is None and result.metric_capabilities == ()


def test_entities_are_decoded_exactly_once_without_path_normalization():
    url = "../api/%2Fthing?a=&#x41;&b=<x>"
    result = _adapt((html.escape(url) + "\n").encode(), ('"' + url + '"').encode())
    assert result.records[0].url == url


def test_empty_completed_output_is_an_empty_candidate_set():
    assert _adapt(b"").records == ()


@pytest.mark.parametrize("data,reason", [
    (b"/api/items?a=1&b=2\n", "noncanonical_html"),
    (b"/api/items?a=1&amp;b=2", "unterminated"),
    (b"\n", "invalid_output_line"),
    (b"/api/other\n", "not_in_frozen_source"),
    (b"Usage: linkfinder\n", "not_in_frozen_source"),
    (b"/api/\x00thing\n", "invalid_output_line"),
    ("/api/한글\n".encode(), "nonascii_loss"),
])
def test_ambiguous_malformed_or_unbound_output_rejected(data, reason):
    with pytest.raises(ValueError, match=reason):
        _adapt(data)


def test_ascii_output_does_not_hide_unicode_loss_in_input():
    with pytest.raises(ValueError, match="nonascii_loss"):
        _adapt(b"/api/items\n", 'fetch("/api/한글items")'.encode())


def test_multiline_literal_cannot_be_split_into_two_candidates():
    with pytest.raises(ValueError, match="not_in_frozen_source"):
        _adapt(b"/api/first\n/api/second\n", b'"/api/first\n/api/second"')


@pytest.mark.parametrize("sources", [{}, {"a": "a" * 64, "b": "b" * 64}])
def test_source_filename_is_never_guessed(sources):
    with pytest.raises(ValueError, match="single_source"):
        _adapt(b"", sources=sources)


def test_source_bytes_must_match_frozen_digest():
    with pytest.raises(ValueError, match="hash_mismatch"):
        _adapt(b"", sources={"source.js": "a" * 64})


@pytest.mark.parametrize("update", [{"domain": True}, {"burp": True}, {"regex": "api"},
                                    {"domain": 0}, {"input_mode": "glob"}])
def test_flags_cannot_silently_change_input_or_output_scope(update):
    with pytest.raises(ValidationError):
        _adapt(b"", flags={**FLAGS, **update})


def test_byte_and_record_budgets_apply(monkeypatch):
    monkeypatch.setattr(adapters, "MAX_OUTPUT_BYTES", 2)
    with pytest.raises(ValueError, match="size_limit"):
        _adapt(b"abc")
    monkeypatch.setattr(adapters, "MAX_OUTPUT_BYTES", 100)
    monkeypatch.setattr(adapters, "MAX_RECORDS", 0)
    with pytest.raises(ValueError, match="record_limit"):
        _adapt(b"/api/items?a=1&amp;b=2\n")
