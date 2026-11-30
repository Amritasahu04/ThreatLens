import pytest
import httpx

from backend.models.target import Target
from backend.scanner.scope import ScopeController
from backend.scanner.http_client import ScanResponse
from backend.scanner.crawler import WebCrawler
from backend.utils.html_parser import HTMLParser


BASE_URL = "http://127.0.0.1:8001"


def create_scope():
    return ScopeController(
        Target(url=BASE_URL, authorized=True)
    )


class FakeHTTPClient:

    def __init__(self):
        self.requested = []

        self.pages = {
            BASE_URL + "/": """
                <a href="/about">About</a>
                <a href="/about">Duplicate</a>
                <a href="/product?id=1">Product</a>
                <a href="/logout">Logout</a>
                <a href="https://example.com">External</a>
            """,
            BASE_URL + "/about": """
                <a href="/">Home</a>
            """
        }

    async def get(self, url):
        self.requested.append(url)

        return ScanResponse(
            url=url,
            status_code=200,
            headers=httpx.Headers({
                "content-type": "text/html"
            }),
            content=self.pages[url].encode(),
            elapsed=0.01
        )


def test_extract_links():

    html = """
    <a href="/login">Login</a>
    <a href="/about">About</a>
    <a href="#top">Top</a>
    """

    links = HTMLParser.extract_links(html, BASE_URL)

    assert len(links) == 2
    assert BASE_URL + "/login" in links


def test_extract_parameters():

    parameters = HTMLParser.extract_parameters(
        BASE_URL + "/search?q=test&page=1"
    )

    assert parameters == ["page", "q"]


def test_extract_forms():

    html = """
    <form action="/login" method="POST">
        <input name="username" required>
        <input name="password" type="password">
    </form>
    """

    forms = HTMLParser.extract_forms(
        html,
        BASE_URL,
        create_scope()
    )

    assert len(forms) == 1
    assert forms[0].method == "POST"
    assert forms[0].in_scope is True
    assert len(forms[0].fields) == 2


def test_should_crawl():

    crawler = WebCrawler(
        create_scope(),
        FakeHTTPClient()
    )

    assert crawler.should_crawl(BASE_URL + "/about")
    assert not crawler.should_crawl(BASE_URL + "/logo.png")
    assert not crawler.should_crawl(BASE_URL + "/logout")
    assert not crawler.should_crawl(BASE_URL + "/product?id=1")
    assert not crawler.should_crawl("https://example.com")


@pytest.mark.asyncio
async def test_crawl_discovery():

    client = FakeHTTPClient()
    crawler = WebCrawler(create_scope(), client)

    result, responses = await crawler.crawl(BASE_URL)

    assert result.pages_crawled == 2
    assert result.total_endpoints == 4
    assert result.external_links == 1
    assert len(responses) == 2

    assert client.requested == [
        BASE_URL + "/",
        BASE_URL + "/about"
    ]


@pytest.mark.asyncio
async def test_crawl_page_limit(monkeypatch):

    from backend.core.config import settings

    monkeypatch.setattr(settings, "MAX_SCAN_PAGES", 1)

    crawler = WebCrawler(
        create_scope(),
        FakeHTTPClient()
    )

    result, _ = await crawler.crawl(BASE_URL)

    assert result.pages_crawled == 1
    assert "page_limit" in result.limits_reached

@pytest.mark.asyncio
async def test_crawl_memory_limit(monkeypatch):

    from backend.core.config import settings

    monkeypatch.setattr(
        settings,
        "MAX_CRAWL_RESPONSE_BYTES",
        1
    )

    crawler = WebCrawler(
        create_scope(),
        FakeHTTPClient()
    )

    result, responses = await crawler.crawl(BASE_URL)

    assert "response_memory_limit" in result.limits_reached
    assert responses == []
    assert result.errors