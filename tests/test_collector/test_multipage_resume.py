"""Tests for multipage collector resume/progress behavior."""

from __future__ import annotations

import hashlib

import httpx
import pytest

from bundleInspector.collector import static as static_module
from bundleInspector.collector.scope import ScopePolicy
from bundleInspector.collector.static import MultiPageStaticCollector
from bundleInspector.config import CrawlerConfig, ScopeConfig
from bundleInspector.storage.artifact_store import ArtifactStore
from bundleInspector.storage.models import (
    AssetProvenance,
    JSReference,
    JSReferenceBodyRef,
    LoadMethod,
)


class _FakeResponse:
    """Minimal async HTTP response double."""

    def __init__(self, text: str, content_type: str = "text/html"):
        self.status_code = 200
        self.text = text
        self.headers = {"content-type": content_type}

    def raise_for_status(self) -> None:
        return None


class _FakeClient:
    """Minimal async client double for multipage static collector tests."""

    def __init__(self, responses: dict[str, _FakeResponse]):
        self._responses = responses
        self.requested_urls: list[str] = []

    async def get(self, url: str) -> _FakeResponse:
        self.requested_urls.append(url)
        return self._responses[url]


def _scope() -> ScopePolicy:
    """Create a permissive first-party scope for example.com."""
    config = ScopeConfig(allowed_domains=["example.com", "*.example.com"])
    return ScopePolicy(config)


def test_static_reference_resume_round_trip_preserves_extra_provenance():
    ref = JSReference(
        url="https://example.com/static/app.js",
        initiator="https://example.com/a",
        load_context="https://example.com/a",
        method=LoadMethod.SCRIPT_TAG,
        provenance=[
            AssetProvenance(
                url="https://example.com/static/app.js",
                initiator="https://example.com/b",
                load_context="https://example.com/b",
                method=LoadMethod.MODULE_PRELOAD,
            )
        ],
    )

    restored = static_module._deserialize_reference(
        static_module._serialize_reference(ref)
    )

    assert restored is not None
    assert restored.provenance == ref.provenance


def test_static_reference_resume_round_trip_preserves_body_descriptor():
    body = b"const inline = true;"
    body_ref = JSReferenceBodyRef(
        kind="inline_utf8",
        sha256=hashlib.sha256(body).hexdigest(),
        plaintext_size=len(body),
    )
    ref = JSReference(
        url="https://example.com/?__bi_inline=0",
        method=LoadMethod.INLINE,
        body_ref=body_ref,
    )

    payload = static_module._serialize_reference(ref)
    restored = static_module._deserialize_reference(payload)

    assert payload["body_ref"] == body_ref.model_dump(mode="json")
    assert "inline_content" not in payload
    assert restored is not None
    assert restored.body_ref == body_ref
    assert restored.inline_content is None


def test_static_reference_resume_rejects_malformed_extra_provenance():
    payload = static_module._serialize_reference(
        JSReference(url="https://example.com/static/app.js")
    )
    payload["provenance"] = [
        {
            "url": "https://example.com/static/app.js",
            "initiator": "https://example.com/a",
            "load_context": "https://example.com/a",
            "method": LoadMethod.MODULE_PRELOAD.value,
        },
        {"url": "", "method": LoadMethod.SCRIPT_TAG.value},
        {"url": "https://example.com/static/app.js", "method": "invalid"},
        "not-a-record",
    ]

    restored = static_module._deserialize_reference(payload)

    assert restored is not None
    assert restored.provenance == [
        AssetProvenance(
            url="https://example.com/static/app.js",
            initiator="https://example.com/a",
            load_context="https://example.com/a",
            method=LoadMethod.MODULE_PRELOAD,
        )
    ]


@pytest.mark.asyncio
@pytest.mark.parametrize("preload_first", [False, True])
async def test_static_collector_preserves_script_and_modulepreload_paths(
    preload_first,
):
    tags = [
        '<script src="/static/app.js"></script>',
        '<link rel="modulepreload" href="/static/app.js">',
    ]
    if preload_first:
        tags.reverse()
    collector = MultiPageStaticCollector(
        CrawlerConfig(max_depth=0, max_pages=1, use_headless=False)
    )
    collector._collector._client = _FakeClient(
        {"https://example.com/": _FakeResponse(f"<html>{''.join(tags)}</html>")}
    )

    refs = [
        ref
        async for ref in collector.collect("https://example.com/", _scope())
    ]

    assert [(ref.url, ref.method) for ref in refs] == [
        ("https://example.com/static/app.js", LoadMethod.SCRIPT_TAG),
        ("https://example.com/static/app.js", LoadMethod.MODULE_PRELOAD),
    ]


@pytest.mark.asyncio
async def test_static_inline_body_is_spooled_before_progress_publication(tmp_path):
    body = "const inlineSecret = 'spooled';"
    store = ArtifactStore(tmp_path / "artifacts")

    async def _body_sink(content, url, kind):
        content_hash, _ = await store.store_js(content, url)
        return JSReferenceBodyRef(
            kind=kind,
            sha256=content_hash,
            plaintext_size=len(content),
        )

    collector = MultiPageStaticCollector(
        CrawlerConfig(max_depth=0, max_pages=1, use_headless=False),
        body_sink=_body_sink,
    )
    collector._collector._client = _FakeClient(
        {
            "https://example.com/": _FakeResponse(
                f"<html><script>{body}</script></html>"
            )
        }
    )
    snapshots: list[dict] = []

    async def _on_progress(state):
        snapshots.append(state)

    collector.on_page_complete = _on_progress
    refs = [
        ref
        async for ref in collector.collect("https://example.com/", _scope())
    ]

    assert len(refs) == 1
    assert refs[0].inline_content is None
    assert refs[0].body_ref is not None
    assert refs[0].body_ref.kind == "inline_utf8"
    assert (
        await store.get_js_exact(
            refs[0].body_ref.sha256,
            refs[0].body_ref.plaintext_size,
        )
        == body.encode("utf-8")
    )
    serialized_refs = [
        item
        for state in snapshots
        for item in state.get("inflight_page", {}).get("discovered_refs", [])
    ]
    assert serialized_refs
    assert all("inline_content" not in item for item in serialized_refs)
    assert all(item.get("body_ref") for item in serialized_refs)


@pytest.mark.asyncio
async def test_unknown_static_reference_resume_version_replays_entire_page():
    page_url = "https://example.com/"
    collector = MultiPageStaticCollector(
        CrawlerConfig(max_depth=0, max_pages=1, use_headless=False)
    )
    collector._collector._client = _FakeClient(
        {
            page_url: _FakeResponse(
                '<html><script src="/static/a.js"></script>'
                '<script src="/static/b.js"></script></html>'
            )
        }
    )
    collector.load_resume_state(
        {
            "reference_resume_version": 999,
            "visited_urls": [page_url],
            "pending_pages": [
                {"url": "https://example.com/future-child", "depth": 0}
            ],
            "collected_js_ref_keys": [
                f"v1:{'0' * 64}",
                f"v1:{'1' * 64}",
            ],
            "inflight_page": {
                "url": page_url,
                "depth": 0,
                "discovered_refs": [
                    {"url": f"{page_url}static/a.js"},
                    {"url": f"{page_url}static/b.js"},
                ],
                "next_ref_index": 2,
                "refs_complete": True,
                "links_complete": True,
            },
        }
    )

    refs = [ref async for ref in collector.collect(page_url, _scope())]

    assert [ref.url for ref in refs] == [
        f"{page_url}static/a.js",
        f"{page_url}static/b.js",
    ]
    assert collector._collector._client.requested_urls == [page_url]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "invalid_body_ref",
    [
        pytest.param(
            {
                "version": 1,
                "authority": "job_artifact_store",
                "kind": "inline_utf8",
                "sha256": "not-a-sha256",
                "plaintext_size": 16,
            },
            id="malformed",
        ),
        pytest.param(
            {
                "version": 999,
                "authority": "job_artifact_store",
                "kind": "inline_utf8",
                "sha256": "1" * 64,
                "plaintext_size": 16,
            },
            id="unknown-version",
        ),
    ],
)
async def test_static_multipage_invalid_nested_body_ref_replays_from_failure_cursor(
    invalid_body_ref,
):
    page_url = "https://example.com/"
    bodies = (
        "const alreadyPublished = true;",
        "const invalidCheckpointBody = true;",
        "const validLiveSuffix = true;",
    )
    urls = [
        static_module.StaticCollector._inline_asset_url(
            page_url,
            index,
            body,
        )
        for index, body in enumerate(bodies)
    ]

    def _valid_ref(index: int) -> JSReference:
        body = bodies[index].encode("utf-8")
        return JSReference(
            url=urls[index],
            method=LoadMethod.INLINE,
            body_ref=JSReferenceBodyRef(
                kind="inline_utf8",
                sha256=hashlib.sha256(body).hexdigest(),
                plaintext_size=len(body),
            ),
        )

    valid_before = _valid_ref(0)
    valid_after = _valid_ref(2)
    collector = MultiPageStaticCollector(
        CrawlerConfig(max_depth=0, max_pages=1, use_headless=False)
    )
    collector._collector._client = _FakeClient({})
    current_version = collector.export_resume_state()[
        "reference_resume_version"
    ]
    collector.load_resume_state(
        {
            "reference_resume_version": current_version,
            "inflight_page": {
                "url": page_url,
                "depth": 0,
                "html_snapshot": "".join(
                    f"<script>{body}</script>" for body in bodies
                ),
                "document_url": page_url,
                "discovered_refs": [
                    static_module._serialize_reference(valid_before),
                    {
                        "url": urls[1],
                        "method": LoadMethod.INLINE.value,
                        "body_ref": invalid_body_ref,
                    },
                    static_module._serialize_reference(valid_after),
                ],
                "next_ref_index": 2,
                "refs_complete": True,
                "links_complete": True,
            },
        }
    )

    # Only the authenticated prefix before the failed raw position is resumable.
    assert [ref.url for ref in collector._inflight_refs] == [
        valid_before.url
    ]
    assert collector._inflight_refs[0].body_ref == valid_before.body_ref
    assert collector._inflight_ref_index == 1
    assert collector._inflight_refs_complete is False
    assert collector.retryable_failures == [
        {
            "url": urls[1],
            "reason": (
                "invalid static reference body descriptor requires page replay"
            ),
            "status": None,
            "phase": "static_crawler",
        }
    ]

    refs = [
        ref
        async for ref in collector.collect(page_url, _scope())
    ]

    assert [(ref.url, ref.inline_content) for ref in refs] == [
        (urls[1], bodies[1]),
        (urls[2], bodies[2]),
    ]
    assert urls[0] not in [ref.url for ref in refs]
    assert collector._collector._client.requested_urls == []


@pytest.mark.asyncio
async def test_multipage_static_collector_streams_refs_and_tracks_page_progress():
    """Multipage static crawl should emit refs page-by-page and expose inflight/pending resume state."""
    collector = MultiPageStaticCollector(CrawlerConfig(max_depth=2, use_headless=False))
    collector._collector._client = _FakeClient({
        "https://example.com": _FakeResponse(
            '<html><head><script src="/static/a.js"></script></head>'
            '<body><a href="/next">next</a></body></html>'
        ),
        "https://example.com/next": _FakeResponse(
            '<html><head><script src="/static/b.js"></script></head><body></body></html>'
        ),
    })

    progress_states: list[dict] = []

    async def _on_page_complete(state):
        progress_states.append(state)

    collector.on_page_complete = _on_page_complete

    refs = [ref async for ref in collector.collect("https://example.com", _scope())]

    assert [ref.url for ref in refs] == [
        "https://example.com/static/a.js",
        "https://example.com/static/b.js",
    ]
    assert collector._collector._client.requested_urls == [
        "https://example.com",
        "https://example.com/next",
    ]
    assert progress_states[0]["inflight_page"]["url"] == "https://example.com"
    assert progress_states[0]["inflight_page"]["depth"] == 0
    assert any(
        state.get("inflight_page", {}).get("url") == "https://example.com"
        and state.get("inflight_page", {}).get("depth") == 0
        and state.get("collected_js_urls") == ["https://example.com/static/a.js"]
        and state.get("inflight_page", {}).get("discovered_refs") == [
            {"url": "https://example.com/static/a.js", "initiator": "https://example.com/", "load_context": "https://example.com/"}
        ]
        and state.get("inflight_page", {}).get("next_ref_index") == 1
        and state.get("inflight_page", {}).get("refs_complete") is True
        for state in progress_states
    )
    assert any(
        state.get("inflight_page", {}).get("discovered_links") == ["https://example.com/next"]
        and state.get("inflight_page", {}).get("next_link_index") == 0
        for state in progress_states
    )
    assert any(
        "<script src=\"/static/a.js\"></script>" in state.get("inflight_page", {}).get("html_snapshot", "")
        for state in progress_states
        if state.get("inflight_page", {}).get("url") == "https://example.com"
    )
    assert progress_states[-1]["pending_pages"] == []
    assert progress_states[-1]["collected_js_urls"] == [
        "https://example.com/static/a.js",
        "https://example.com/static/b.js",
    ]
    assert "inflight_page" not in progress_states[-1]


@pytest.mark.asyncio
async def test_multipage_static_collector_resumes_from_saved_page_queue():
    """Saved visited/pending page state should let static multipage crawl continue without restarting from root."""
    collector = MultiPageStaticCollector(CrawlerConfig(max_depth=2, use_headless=False))
    collector._collector._client = _FakeClient({
        "https://example.com": _FakeResponse(
            '<html><head><script src="/static/a.js"></script></head>'
            '<body><a href="/next">next</a></body></html>'
        ),
        "https://example.com/next": _FakeResponse(
            '<html><head><script src="/static/b.js"></script></head><body></body></html>'
        ),
    })
    collector.load_resume_state({
        "visited_urls": ["https://example.com"],
        "pending_pages": [{"url": "https://example.com/next", "depth": 1}],
    })

    refs = [ref async for ref in collector.collect("https://example.com", _scope())]

    assert [ref.url for ref in refs] == ["https://example.com/static/b.js"]
    assert collector._collector._client.requested_urls == ["https://example.com/next"]


@pytest.mark.asyncio
async def test_static_resume_ref_cursor_uses_original_positions_after_filtering():
    class _RaisingClient:
        async def get(self, url: str):
            raise AssertionError(
                f"page fetch should not run for an authenticated ref suffix: {url}"
            )

    collector = MultiPageStaticCollector(
        CrawlerConfig(max_depth=0, use_headless=False)
    )
    collector._collector._client = _RaisingClient()
    collector.load_resume_state(
        {
            "reference_resume_version": 1,
            "inflight_page": {
                "url": "https://example.com",
                "depth": 0,
                "discovered_refs": [
                    {"url": ""},
                    {
                        "url": "https://example.com/static/pending.js",
                        "initiator": "https://example.com",
                        "load_context": "https://example.com",
                    },
                ],
                "next_ref_index": 1,
                "refs_complete": True,
                "links_complete": True,
            },
        }
    )

    refs = [
        ref
        async for ref in collector.collect("https://example.com", _scope())
    ]

    assert [ref.url for ref in refs] == [
        "https://example.com/static/pending.js"
    ]


def test_static_resume_ref_cursor_beyond_raw_list_is_clamped_after_filtering():
    collector = MultiPageStaticCollector(
        CrawlerConfig(max_depth=0, use_headless=False)
    )
    collector.load_resume_state(
        {
            "reference_resume_version": 1,
            "inflight_page": {
                "url": "https://example.com",
                "depth": 0,
                "discovered_refs": [
                    {"url": ""},
                    {"url": "https://example.com/static/consumed.js"},
                ],
                "next_ref_index": 999,
                "refs_complete": True,
                "links_complete": True,
            },
        }
    )

    assert collector._inflight_ref_index == 1
    assert (
        collector.export_resume_state()["inflight_page"]["next_ref_index"]
        == 1
    )


@pytest.mark.asyncio
async def test_static_resume_link_cursor_uses_original_positions_after_filtering():
    child_url = "https://example.com/next"
    collector = MultiPageStaticCollector(
        CrawlerConfig(max_depth=1, max_pages=2, use_headless=False)
    )
    collector._collector._client = _FakeClient(
        {
            child_url: _FakeResponse(
                '<html><script src="/static/from-child.js"></script></html>'
            )
        }
    )
    collector.load_resume_state(
        {
            "reference_resume_version": 1,
            "inflight_page": {
                "url": "https://example.com",
                "depth": 0,
                "discovered_refs": [
                    {"url": "https://example.com/static/already-consumed.js"}
                ],
                "next_ref_index": 1,
                "refs_complete": True,
                "discovered_links": [
                    {"url": "malformed"},
                    child_url,
                ],
                "next_link_index": 1,
                "links_complete": True,
            },
        }
    )

    refs = [
        ref
        async for ref in collector.collect("https://example.com", _scope())
    ]

    assert collector._collector._client.requested_urls == [child_url]
    assert [ref.url for ref in refs] == [
        "https://example.com/static/from-child.js"
    ]


@pytest.mark.asyncio
async def test_multipage_static_collector_resumes_from_inflight_page():
    """Saved inflight page state should be re-queued first during resume."""
    collector = MultiPageStaticCollector(CrawlerConfig(max_depth=2, use_headless=False))
    collector._collector._client = _FakeClient({
        "https://example.com/next": _FakeResponse(
            '<html><head><script src="/static/b.js"></script></head><body></body></html>'
        ),
    })
    collector.load_resume_state({
        "visited_urls": ["https://example.com"],
        "pending_pages": [],
        "inflight_page": {"url": "https://example.com/next", "depth": 1},
    })

    refs = [ref async for ref in collector.collect("https://example.com", _scope())]

    assert [ref.url for ref in refs] == ["https://example.com/static/b.js"]
    assert collector._collector._client.requested_urls == ["https://example.com/next"]


@pytest.mark.asyncio
async def test_multipage_static_collector_resumes_with_collected_js_urls_and_skips_duplicate_ref():
    """Saved collected JS URLs should suppress duplicate ref emission inside a resumed inflight page."""
    collector = MultiPageStaticCollector(CrawlerConfig(max_depth=2, use_headless=False))
    collector._collector._client = _FakeClient({
        "https://example.com/next": _FakeResponse(
            '<html><head>'
            '<script src="/static/a.js"></script>'
            '<script src="/static/b.js"></script>'
            '</head><body></body></html>'
        ),
    })
    collector.load_resume_state({
        "visited_urls": ["https://example.com"],
        "collected_js_urls": ["https://example.com/static/a.js"],
        "pending_pages": [],
        "inflight_page": {"url": "https://example.com/next", "depth": 1},
    })

    refs = [ref async for ref in collector.collect("https://example.com", _scope())]

    assert [ref.url for ref in refs] == ["https://example.com/static/b.js"]
    assert collector._collector._client.requested_urls == ["https://example.com/next"]


@pytest.mark.asyncio
async def test_multipage_static_collector_resumes_with_saved_link_iteration_progress():
    """Saved inflight link progress should avoid re-extracting page links from the beginning."""
    collector = MultiPageStaticCollector(CrawlerConfig(max_depth=2, use_headless=False))
    collector._collector._client = _FakeClient({
        "https://example.com/next": _FakeResponse(
            '<html><head><script src="/static/b.js"></script></head><body></body></html>'
        ),
    })

    def _raise_if_called(soup, base_url, scope):
        raise AssertionError("_extract_page_links should not run when inflight link progress is restored")

    collector._extract_page_links = _raise_if_called
    collector.load_resume_state({
        "visited_urls": ["https://example.com"],
        "pending_pages": [],
        "inflight_page": {
            "url": "https://example.com/next",
            "depth": 1,
            "discovered_links": [
                "https://example.com/already-seen",
            ],
            "next_link_index": 1,
        },
    })

    refs = [ref async for ref in collector.collect("https://example.com", _scope())]

    assert [ref.url for ref in refs] == ["https://example.com/static/b.js"]
    assert collector._collector._client.requested_urls == ["https://example.com/next"]
    assert collector._pending_pages == []


@pytest.mark.asyncio
async def test_multipage_static_collector_resumes_with_saved_ref_iteration_progress_without_refetch():
    """Saved inflight ref progress should replay remaining refs without fetching the page again when ref discovery already completed."""

    class _RaisingClient:
        requested_urls: list[str] = []

        async def get(self, url: str):
            raise AssertionError("page fetch should not run when inflight ref progress is restored")

    collector = MultiPageStaticCollector(CrawlerConfig(max_depth=0, use_headless=False))
    collector._collector._client = _RaisingClient()
    collector.load_resume_state({
        "visited_urls": [],
        "pending_pages": [],
        "inflight_page": {
            "url": "https://example.com",
            "depth": 0,
            "discovered_refs": [
                {
                    "url": "https://example.com/static/a.js",
                    "initiator": "https://example.com",
                    "load_context": "https://example.com",
                },
                {
                    "url": "https://example.com/static/b.js",
                    "initiator": "https://example.com",
                    "load_context": "https://example.com",
                },
            ],
            "next_ref_index": 1,
            "refs_complete": True,
        },
    })

    refs = [ref async for ref in collector.collect("https://example.com", _scope())]

    assert [ref.url for ref in refs] == ["https://example.com/static/b.js"]


@pytest.mark.asyncio
async def test_multipage_static_collector_resumes_partial_ref_discovery_from_html_snapshot():
    """Saved HTML snapshots should let partial ref discovery resume without refetching the page."""

    class _RaisingClient:
        requested_urls: list[str] = []

        async def get(self, url: str):
            raise AssertionError("page fetch should not run when html_snapshot is restored")

    collector = MultiPageStaticCollector(CrawlerConfig(max_depth=0, use_headless=False))
    collector._collector._client = _RaisingClient()
    collector.load_resume_state({
        "visited_urls": [],
        "pending_pages": [],
        "inflight_page": {
            "url": "https://example.com",
            "depth": 0,
            "html_snapshot": (
                '<html><head>'
                '<script src="/static/a.js"></script>'
                '<script src="/static/b.js"></script>'
                "</head><body></body></html>"
            ),
            "discovered_refs": [],
            "next_ref_index": 0,
            "refs_complete": False,
        },
    })

    refs = [ref async for ref in collector.collect("https://example.com", _scope())]

    assert [ref.url for ref in refs] == [
        "https://example.com/static/a.js",
        "https://example.com/static/b.js",
    ]


@pytest.mark.asyncio
async def test_multipage_static_collector_resumes_link_extraction_from_html_snapshot_without_refetch():
    """Saved HTML snapshots should let pending link extraction resume without refetching the root page."""
    collector = MultiPageStaticCollector(CrawlerConfig(max_depth=1, use_headless=False))
    collector._collector._client = _FakeClient({
        "https://example.com/next": _FakeResponse(
            '<html><head><script src="/static/b.js"></script></head><body></body></html>'
        ),
    })
    collector.load_resume_state({
        "visited_urls": [],
        "pending_pages": [],
        "inflight_page": {
            "url": "https://example.com",
            "depth": 0,
            "html_snapshot": (
                '<html><head><script src="/static/a.js"></script></head>'
                '<body><a href="/next">next</a></body></html>'
            ),
            "discovered_refs": [
                {
                    "url": "https://example.com/static/a.js",
                    "initiator": "https://example.com",
                    "load_context": "https://example.com",
                },
            ],
            "next_ref_index": 1,
            "refs_complete": True,
            "links_complete": False,
        },
    })

    refs = [ref async for ref in collector.collect("https://example.com", _scope())]

    assert [ref.url for ref in refs] == ["https://example.com/static/b.js"]
    assert collector._collector._client.requested_urls == ["https://example.com/next"]


@pytest.mark.asyncio
async def test_multipage_static_collector_resumes_with_completed_empty_link_state_without_reextract():
    """Completed empty link state should suppress link extraction on resumed pages with no discovered links."""

    class _RaisingClient:
        requested_urls: list[str] = []

        async def get(self, url: str):
            raise AssertionError("page fetch should not run when ref discovery already completed")

    collector = MultiPageStaticCollector(CrawlerConfig(max_depth=2, use_headless=False))
    collector._collector._client = _RaisingClient()

    def _raise_if_called(soup, base_url, scope):
        raise AssertionError("_extract_page_links should not run when empty link completion is restored")

    collector._extract_page_links = _raise_if_called
    collector.load_resume_state({
        "visited_urls": [],
        "pending_pages": [],
        "inflight_page": {
            "url": "https://example.com",
            "depth": 0,
            "discovered_refs": [
                {
                    "url": "https://example.com/static/a.js",
                    "initiator": "https://example.com",
                    "load_context": "https://example.com",
                },
            ],
            "next_ref_index": 1,
            "refs_complete": True,
            "discovered_links": [],
            "next_link_index": 0,
            "links_complete": True,
        },
    })

    refs = [ref async for ref in collector.collect("https://example.com", _scope())]

    assert refs == []


def _structured_work(value) -> int:
    if isinstance(value, dict):
        return 1 + sum(
            _structured_work(key) + _structured_work(item)
            for key, item in value.items()
        )
    if isinstance(value, (list, tuple, set)):
        return 1 + sum(_structured_work(item) for item in value)
    return 1


@pytest.mark.asyncio
async def test_multipage_static_progress_export_work_is_geometrically_bounded():
    count = 128
    collector = MultiPageStaticCollector(
        CrawlerConfig(max_depth=2, use_headless=False)
    )
    collector._inflight_page = ("https://example.com", 0)
    callbacks = 0
    structured_work = 0

    async def _on_page_complete(state):
        nonlocal callbacks, structured_work
        callbacks += 1
        structured_work += _structured_work(state)

    collector.on_page_complete = _on_page_complete
    for index in range(count):
        collector._inflight_refs.append(
            JSReference(url=f"https://example.com/static/{index:03d}.js")
        )
        collector._inflight_ref_index = index + 1
        await collector._notify_page_complete()

    assert callbacks <= 9
    assert structured_work <= count * 12
    assert collector.export_resume_state()[
        "inflight_page"
    ]["next_ref_index"] == count


@pytest.mark.asyncio
@pytest.mark.parametrize("reverse_order", [False, True])
async def test_multipage_static_preserves_shared_script_provenance_from_each_page(
    reverse_order,
):
    root = "https://example.com/"
    page_urls = [
        "https://example.com/a",
        "https://example.com/b",
    ]
    if reverse_order:
        page_urls.reverse()
    links = "".join(f'<a href="{url}">page</a>' for url in page_urls)
    collector = MultiPageStaticCollector(
        CrawlerConfig(max_depth=1, max_pages=3, use_headless=False)
    )
    collector._collector._client = _FakeClient(
        {
            root: _FakeResponse(f"<html><body>{links}</body></html>"),
            "https://example.com/a": _FakeResponse(
                '<html><script src="/static/shared.js"></script></html>'
            ),
            "https://example.com/b": _FakeResponse(
                '<html><script src="/static/shared.js"></script></html>'
            ),
        }
    )

    refs = [ref async for ref in collector.collect(root, _scope())]

    assert [ref.url for ref in refs] == [
        "https://example.com/static/shared.js",
        "https://example.com/static/shared.js",
    ]
    assert {ref.initiator for ref in refs} == {
        "https://example.com/a",
        "https://example.com/b",
    }


@pytest.mark.asyncio
async def test_multipage_static_real_export_round_trip_resumes_inflight_suffix():
    config = CrawlerConfig(max_depth=0, max_pages=1, use_headless=False)
    page_url = "https://example.com/"
    refs = [
        JSReference(url=f"{page_url}static/{name}.js")
        for name in ("a", "b")
    ]
    original = MultiPageStaticCollector(config)
    original._visited_urls = {page_url}
    original._inflight_page = (page_url, 0)
    original._inflight_refs = refs
    original._inflight_ref_index = 1
    original._inflight_refs_complete = True
    original._inflight_links_complete = True
    state = original.export_resume_state()

    resumed = MultiPageStaticCollector(config)
    resumed.load_resume_state(state)
    refs_after_resume = [
        ref async for ref in resumed.collect(page_url, _scope())
    ]

    assert [ref.url for ref in refs_after_resume] == [refs[1].url]


@pytest.mark.asyncio
async def test_multipage_static_replays_saved_ref_suffix_before_link_refetch(
    monkeypatch,
):
    config = CrawlerConfig(
        max_depth=1,
        max_pages=2,
        max_retries=0,
        use_headless=False,
    )
    page_url = "https://example.com/"
    refs = [
        JSReference(url=f"{page_url}static/{name}.js")
        for name in ("a", "b")
    ]
    original = MultiPageStaticCollector(config)
    original._visited_urls = {page_url}
    original._inflight_page = (page_url, 0)
    original._inflight_refs = refs
    original._inflight_ref_index = 1
    original._inflight_refs_complete = True
    original._inflight_links_complete = False

    resumed = MultiPageStaticCollector(config)
    resumed.load_resume_state(original.export_resume_state())
    resumed._collector._client = object()
    refetch_attempted = False

    async def _fail_refetch(url, scope):
        nonlocal refetch_attempted
        del scope
        refetch_attempted = True
        raise httpx.RequestError(
            "transient link refetch failure",
            request=httpx.Request("GET", url),
        )

    monkeypatch.setattr(resumed._collector, "_request", _fail_refetch)
    yielded = [ref async for ref in resumed.collect(page_url, _scope())]

    assert refetch_attempted
    assert [ref.url for ref in yielded] == [refs[1].url]
