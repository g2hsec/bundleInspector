"""Frameworks and applications: cookie structures, names rebuilt offline, error documents, rivals."""

from __future__ import annotations

import base64
import hashlib
import json
import uuid

import pytest

from bundleInspector.core.server_info.catalog import load_catalog
from bundleInspector.core.server_info.cookies import (
    COOKIE_SHAPES,
    cookie_shape,
    derived_name,
    inner_cookie_name,
)
from bundleInspector.core.server_info.prestashop import PRESTASHOP_VERSIONS
from tests.fixtures.server_info import (
    NGINX_404,
    SITE,
    levels,
    new_state,
    observe,
    page,
    products,
    report_of,
)

CATALOG = load_catalog()
SIGNED, SHORT = "A" * 43, "b" * 27


def b64(data: object, url: bool = False) -> str:
    raw = data if isinstance(data, bytes) else json.dumps(data, separators=(",", ":")).encode()
    return (base64.urlsafe_b64encode(raw).decode().rstrip("=") if url else base64.b64encode(raw).decode())


LARAVEL = b64({"iv": "aXY=", "value": "dg==", "mac": "0" * 64, "tag": ""})
FLASK = f"{b64({'user': 'a@b.example'}, url=True)}.ZxYwVu.{SHORT}"
SHAPES = {
    "laravel_encrypted": ("any", LARAVEL),
    "aspnetcore_dataprotection": ("any", "CfDJ8" + "Ab_-" * 12),
    "phoenix_signed": ("_app_key", f"SFMyNTY.{b64(b'term', url=True)}.{SIGNED}"),
    "plug_encrypted": ("_app_key", "XCP." + "aB3-" * 12),
    "plug_encrypted_legacy": ("_app_key", "QTEyOEdDTQ.aa.bb.cc.dd"),
    "jwt": ("session", f"{b64({'alg': 'HS256', 'typ': 'JWT'}, url=True)}.{b64({'sub': '1'}, url=True)}.{SIGNED}"),
    "express_signed": ("sid", f"s:{'x' * 32}.{'A+/b' * 10}abc"),
    "rails_encrypted_gcm": ("_app_session", f"{'QUJD' * 8}--{'A' * 16}--{'B' * 22}=="),
    "rails_signed": ("_app_session", f"{'QUJD' * 8}--{'0f' * 20}"),
    "django_signed": ("messages", f"{b64({'a': 1}, url=True)}:1rZxYw:{SIGNED}"),
    "itsdangerous_sha1_zlib": ("session", f".eJwrz.ZxYwVu.{SHORT}"),
    "itsdangerous_sha1": ("session", FLASK),
    "itsdangerous_sha1_stdb64": ("session", f"{'ab+/' * 4}ZQ==.ZxYwVu.{SHORT}"),
    "bigip_ipv4": ("BIGipServerpool", "1677787402.36895.0000"),
    "tornado_xsrf": ("_xsrf", f"2|0f1e2d3c|{'ab' * 16}|1719830096"),
    "aspnetcore_culture": (".AspNetCore.Culture", "c=ko-KR|uic=ko-KR"),
    "spring_session_b64uuid": ("SESSION", b64(b"0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0")),
    "aspnet_sessionid": ("ASP.NET_SessionId", "abcdefghijklmnopqrstuv05"),
    "django_csrf_64": ("csrftoken", "aB3d" * 16),
    "django_csrf_32": ("csrftoken", "aB3d" * 8),
    "django_dbsession": ("sessionid", "ab3d" * 8),
    "php_sid": ("PHPSESSID", "0f1e" * 8),
    "magento_vary_sha1": ("X-Magento-Vary", "0f1e" * 10),
    "magento_vary_sha256": ("X-Magento-Vary", "0f1e" * 16),
    "apache_usertrack": ("Apache", "c0a80101.5f0a1b2c3d4e5"),
    "jeus_route_b64": ("JSESSIONID", f"{'0Aa' * 10}.{b64(b'domain/server1')}"),
}


def test_every_shape_has_an_example() -> None:
    assert set(SHAPES) == COOKIE_SHAPES


@pytest.mark.parametrize("shape", sorted(SHAPES))
def test_cookie_structures(shape: str) -> None:
    name, value = SHAPES[shape]
    assert cookie_shape(name, value) == shape
    assert cookie_shape(name, value + "!") != shape
    assert cookie_shape(name, "x" * 9000) is None


@pytest.mark.parametrize(("name", "value"), [
    ("session", str(uuid.UUID(int=5))), ("id", "0f1e" * 8), ("PHPSESSID", "0F1E" * 8), ("SESSION", "A" * 48),
    ("SESSION", b64(b"0F1E2D3C-4B5A-6978-8796-A5B4C3D2E1F0")), ("JSESSIONID", "0AbC.node01"), ("a", ""), ("a", "1"),
    ("a", "eyJpdiI6" + "[" * 20), ("a", "eyJ" + "W1tb" * 1500 + ".aa.aa"), ("a", b64({"iv": 1, "value": 2})),
    ("a", b64({"iv": 1, "value": 2, "mac": 3, "extra": 4})), ("a", "\udce9\u00ff%ff%zz"),
])
def test_other_values_have_no_structure(name: str, value: str) -> None:
    assert cookie_shape(name, value) is None


def test_a_deeply_nested_value_is_no_error() -> None:
    nested = b64(b'{"iv":' + b"[" * 5000 + b"]" * 5000 + b"}")[:8000]
    assert cookie_shape("a", nested) is None
    head = b64(b"[" * 2900, url=True)
    assert cookie_shape("a", f"{head}.aaaa.bbbb") is None


def test_a_session_that_looks_like_a_token_is_not_one() -> None:
    """An uncompressed Flask session starts with ``eyJ`` too; only ``alg`` tells them apart."""
    assert FLASK.startswith("eyJ")
    assert set(levels([page(200, "", Set_Cookie=f"session={FLASK}")])) == {"app/python", "app/flask", "origin/werkzeug", "app/starlette"}
    assert levels([page(200, "", Set_Cookie=f"session={SHAPES['jwt'][1]}")]) == {}


def test_names_behind_a_gateway() -> None:
    assert inner_cookie_name("BNES_JSESSIONID") == "JSESSIONID"
    assert inner_cookie_name("AMWEBJCT!%2Fapp!PHPSESSID") == "PHPSESSID"
    assert inner_cookie_name("session") is None is inner_cookie_name("BNES_")


# --- names that are hashes of public data ----------------------------------------------------------


def md5(text: str) -> str:
    return hashlib.md5(text.encode(), usedforsecurity=False).hexdigest()


def test_names_rebuilt_from_the_address() -> None:
    page_url = "https://www.example.com/blog/2024/post"
    assert derived_name("wordpress_logged_in_" + md5("https://www.example.com"), page_url) == ("wordpress-cookiehash", "https")
    assert derived_name("wordpress_sec_" + md5("http://example.com/blog"), page_url) == ("wordpress-cookiehash", "http")
    assert derived_name("SSESS" + hashlib.sha256(b"www.example.com").hexdigest()[:32], page_url) == ("drupal-session", "")
    assert derived_name(md5("ck_visit_ip"), page_url) == ("gnuboard-visit", "")
    for version in (PRESTASHOP_VERSIONS[0], PRESTASHOP_VERSIONS[-1]):
        name = "PrestaShop-" + md5(f"{version}ps-s1www.example.com")
        assert derived_name(name, page_url) == ("prestashop-cookie", version)
    for name in ("wordpress_logged_in_" + md5("https://other.example"), "PrestaShop-" + "0" * 32, "SESS" + "0" * 32, "x"):
        assert derived_name(name, page_url) is None


def test_the_number_of_rebuilt_names_is_limited() -> None:
    deep = "/".join(["a"] * 200)
    name = "wordpress_logged_in_" + md5("https://www.example.com/" + "/".join(["a"] * 20))
    assert derived_name(name, f"https://www.example.com/{deep}/x") is None


def test_a_rebuilt_name_is_evidence() -> None:
    name = "PrestaShop-" + md5("8.1.5ps-s1app.example.com")
    shop = products(report_of([page(200, "", Set_Cookie=f"{name}=x")]))["app/prestashop"]
    assert shop.version.text == "8.1.5"


# --- error documents -------------------------------------------------------------------------------

JSON = "application/json"
DOCUMENTS = {
    "nestjs": ['{"message":"Cannot GET /x","error":"Not Found","statusCode":404}',
               '{"statusCode":404,"message":"Cannot GET /x","error":"Not Found"}'],
    "fastify": ['{"message":"Route GET:/x not found","error":"Not Found","statusCode":404}'],
    "hapi": ['{"statusCode":404,"error":"Not Found","message":"Not Found"}'],
    "spring-boot": ['{"timestamp":"2024-07-01T10:00:00.000+00:00","status":404,"error":"Not Found","path":"/x"}',
                    '{"timestamp":"2024-07-01T10:00:00.000+00:00","path":"/x","status":404,"error":"Not Found","requestId":"a-1"}'],
    "nitro": ['{"error":true,"url":"http://x/x","statusCode":404,"statusMessage":"Cannot find any route","message":"m"}',
              '{"error":true,"url":"http://x/x","status":404,"statusText":"Cannot find any route","message":"m"}'],
}


@pytest.mark.parametrize("product", sorted(DOCUMENTS))
def test_the_order_of_keys_names_the_framework(product: str) -> None:
    for document in DOCUMENTS[product]:
        found = {name.partition("/")[2] for name in levels([page(404, document, JSON)])}
        assert found & set(DOCUMENTS) == {product}, document
        assert levels([page(200, document, JSON)]) == {}, "an error document needs an error status"
        reordered = json.dumps(dict(sorted(json.loads(document).items())), separators=(",", ":"))
        assert not {name.partition("/")[2] for name in levels([page(404, reordered, JSON)])} & set(DOCUMENTS), reordered


def version_of(product: str, *answers: tuple[object, ...]) -> tuple[str | None, str | None, str | None] | None:
    found = {item.product_id: item for item in products(report_of(list(answers))).values()}
    version = found[product].version
    return None if version is None else (version.text, version.minimum, version.maximum_exclusive)


def test_version_steps() -> None:
    def problem(rfc: str) -> str:
        return f'{{"type":"https://tools.ietf.org/html/{rfc}","title":"Not Found","status":404,"traceId":"00-a-b-00"}}'

    assert version_of("aspnet-core", page(404, problem("rfc9110#section-15.5.5"), "application/problem+json"))[1:] == ("8", None)
    assert version_of("aspnet-core", page(404, problem("rfc7231#section-6.5.4"), "application/problem+json"))[1:] == (None, "8")
    assert version_of("nestjs", page(404, DOCUMENTS["nestjs"][0], JSON))[1:] == ("10", None)
    assert version_of("nestjs", page(404, DOCUMENTS["nestjs"][1], JSON))[1:] == ("7", "10")

    names = ("RSC", "Next-Router-State-Tree", "Next-Router-Prefetch", "Next-Router-Segment-Prefetch")
    assert version_of("nextjs", page(200, "", Vary=", ".join(names[:3])))[1:] == ("14", "15")
    assert version_of("nextjs", page(200, "", Vary=", ".join(names)))[1:] == ("15", "16")
    assert version_of("nextjs", page(200, "", Vary=", ".join(names).lower()))[1:] == ("15", None)

    shared = {"Cache_Control": "no-cache, no-store, max-age=0, must-revalidate", "Pragma": "no-cache", "Expires": "0",
              "X_Content_Type_Options": "nosniff", "X_Frame_Options": "DENY"}
    assert version_of("spring-security", page(200, "", **shared, X_XSS_Protection="0"))[1:] == ("6.0", None)
    assert version_of("spring-security", page(200, "", **shared, X_XSS_Protection="1; mode=block"))[1:] == ("5.0", "6.0")

    helmet = {"Origin_Agent_Cluster": "?1", "X_DNS_Prefetch_Control": "off", "X_Download_Options": "noopen"}
    assert version_of("helmet", page(200, "", **helmet))[1] == "5"
    assert version_of("django", page(404, (
        "<title>Not Found</title></head><body>\n  <h1>Not Found</h1>"
        "<p>The requested resource was not found on this server.</p>")))[1] == "3.0"


@pytest.mark.parametrize("title", [
    "The page you were looking for doesn't exist (404)", "The page you were looking for doesn\u2019t exist (404 Not found)",
    "The page you were looking for doesn\u2019t exist (404 Not Found)",
])
def test_rails_pages_of_every_generation(title: str) -> None:
    body = f"<!DOCTYPE html><html><head><title>{title}</title></head></html>"
    assert "app/rails" in levels([page(404, body)])
    assert levels([page(200, body)]) == {}


def test_a_development_page_is_marked() -> None:
    body = ("<title>Page not found at /x</title><p>Using the URLconf defined in <code>site.urls</code>, "
            "Django tried these URL patterns, in this order:</p>")
    report = report_of([page(404, body)])
    assert "development_page" in report.hosts[0].notes and "app/django" in products(report)


# --- products that share a mark --------------------------------------------------------------------


@pytest.mark.parametrize(("answer", "present", "absent"), [
    (page(200, "", X_Remix_Reload_Document="true", X_React_Router_Route_Discovery="lazy"), "react-router", "remix"),
    (page(200, "<!--[--><!--]-->", X_Sveltekit_Page="true"), "svelte", "vue"),
    (page(200, '<p data-server-rendered="true"><!--[--><!--]--></p>'), "vue", "svelte"),
    (page(200, '<input name="__RequestVerificationToken">', Set_Cookie=".AspNetCore.Session=x"), "aspnet-core", "aspnet"),
    (page(200, "", Set_Cookie="_gitlab_session=x"), "gitlab", "java"),
    (page(200, "", Set_Cookie=".AspNetCore.Cookies=x"), "aspnet-core", "aspnet"),
    (page(200, "", Set_Cookie="JSESSIONIDADSSP=x"), "manageengine", "tomcat"),
])
def test_the_specific_product_wins(answer: tuple[object, ...], present: str, absent: str) -> None:
    found = {name.partition("/")[2] for name in levels([answer])}
    assert present in found and absent not in found


def test_an_undecided_mark_names_both() -> None:
    found = {name.partition("/")[2] for name in levels([page(200, "", X_Remix_Reload_Document="true")])}
    assert {"react-router", "remix"} <= found


def test_implied_products_stop_after_two_steps() -> None:
    assert set(levels([page(200, "", Set_Cookie="laravel_session=x")])) == {"app/laravel", "app/php"}
    assert set(levels([page(200, "", X_Powered_By="PHP/8.2.1")])) == {"app/php"}


# --- traps -----------------------------------------------------------------------------------------


def test_a_static_copy_of_a_site_names_no_server() -> None:
    copy = ('<meta name="generator" content="WordPress 6.5.2"/><script src="/wp-content/themes/a/a.js"></script>'
            '<div id="___gatsby"></div><script src="/_framework/blazor.webassembly.js"></script>'
            '<script id="__NEXT_DATA__" type="application/json">{}</script><script src="/_next/static/a.js"></script>')
    report = report_of([page(200, copy)])
    assert "content_only" in products(report)["app/wordpress"].notes
    server = {name: item.level for name, item in products(report).items()
              if item.product_id in {"nodejs", "dotnet", "aspnet-core"} and item.level != "low"}
    assert server == {}
    assert {"client/gatsby", "client/nextjs", "client/blazor"} <= set(products(report))
    served = report_of([page(200, copy, X_Pingback=f"{SITE}/xmlrpc.php", Set_Cookie="wordpress_test_cookie=x")])
    assert "content_only" not in products(served)["app/wordpress"].notes


def test_quoted_and_shared_texts_name_nothing() -> None:
    article = "<h1>How to fix</h1><pre>Whitelabel Error Page</pre><p>Cannot GET /x</p>" + NGINX_404
    assert levels([page(200, article)]) == {}
    for body in ("Not Found", "", '{"message":"Not Found"}'):
        found = levels([page(404, body, JSON if body.startswith("{") else "text/plain")])
        assert set(found.values()) <= {"low"}, body
    for cookie in ("XSRF-TOKEN", "_csrf", "csrfToken", "session", "token"):
        assert set(levels([page(200, "", Set_Cookie=f"{cookie}=x")]).values()) <= {"low"}, cookie
    assert "app/tomcat" not in levels([page(200, "", Set_Cookie="JSESSIONID=0123456789ABCDEF0123456789ABCDEF")])


def test_an_echoed_request_id_is_no_evidence() -> None:
    assert levels([page(200, "", X_Request_Id=str(uuid.UUID(int=7)))]) == {}


def test_front_and_back_differ_without_a_contradiction() -> None:
    report = report_of([page(200, "", X_Powered_By="Next.js"), page(200, "", X_Powered_By="WordPress VIP",
                                                                  Set_Cookie="wordpress_test_cookie=x")])
    assert {"app/nextjs", "app/wordpress"} <= set(products(report))
    assert "inconsistent_evidence" not in report.hosts[0].notes


def test_no_value_of_a_structure_is_stored() -> None:
    state = new_state()
    answers = [page(200, "", Set_Cookie=f"{name}={value}; Path=/; HttpOnly") for name, value in SHAPES.values()]
    observe(answers, state=state)
    stored = json.dumps(state.to_state(), ensure_ascii=False)
    for shape, (_, value) in SHAPES.items():
        if shape == "aspnetcore_culture":
            continue  # a language, and also part of the example of nothing else
        assert value not in stored and value[:20] not in stored, shape
