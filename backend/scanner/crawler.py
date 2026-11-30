from collections import deque
from urllib.parse import urlsplit

from backend.core.config import settings
from backend.core.logger import logger
from backend.core.exceptions import ThreatLensError

from backend.models.endpoint import Endpoint
from backend.models.recon import ReconResult

from backend.scanner.scope import ScopeController
from backend.scanner.http_client import (
    AsyncHTTPClient,
    ScanResponse
)

from backend.utils.html_parser import HTMLParser


class WebCrawler:

    SKIPPED_EXTENSIONS = (
        ".jpg", ".jpeg", ".png", ".gif",
        ".svg", ".ico", ".webp",
        ".css", ".js", ".woff", ".woff2",
        ".pdf", ".zip", ".mp4", ".mp3"
    )

    SKIPPED_SEGMENTS = {
        "logout", "signout", "sign-out",
        "delete", "remove", "reset"
    }

    def __init__(
        self,
        scope: ScopeController,
        client: AsyncHTTPClient
    ):
        self.scope = scope
        self.client = client

    def should_crawl(self, url: str) -> bool:
        parsed = urlsplit(url)
        path = parsed.path.lower()

        if path.endswith(self.SKIPPED_EXTENSIONS):
            return False

        segments = set(path.split("/"))

        if segments & self.SKIPPED_SEGMENTS:
            return False

        # Inventory parameterized URLs without requesting them.
        if parsed.query:
            return False

        return self.scope.is_allowed(url)

    async def crawl(
        self,
        start_url: str
    ) -> tuple[ReconResult, list[ScanResponse]]:

        start_url = self.scope.validate(start_url)

        result = ReconResult()
        responses = []
        retained_bytes = 0

        queue = deque([(start_url, 0)])
        inventory = {}
        visited = set()
        external = set()

        max_inventory = settings.MAX_SCAN_PAGES * 10

        inventory[start_url] = Endpoint(
            url=start_url,
            query_parameters=HTMLParser.extract_parameters(
                start_url
            )
        )

        while queue:

            if len(visited) >= settings.MAX_SCAN_PAGES:
                result.limits_reached.append("page_limit")
                break

            url, depth = queue.popleft()

            if url in visited:
                continue

            if depth > settings.MAX_CRAWL_DEPTH:
                continue

            if not self.should_crawl(url):
                continue

            visited.add(url)
            endpoint = inventory[url]

            logger.info(f"Crawling page at depth {depth}")

            try:
                response = await self.client.get(url)

            except ThreatLensError as exc:
                result.errors.append(
                    f"{type(exc).__name__}: {urlsplit(url).path}"
                )
                continue

            endpoint.fetched = True
            endpoint.status_code = response.status_code
            endpoint.content_type = response.headers.get(
                "content-type", ""
            )

            result.pages_crawled += 1
            if (
                retained_bytes + len(response.content)
                > settings.MAX_CRAWL_RESPONSE_BYTES
            ):
                result.limits_reached.append(
                    "response_memory_limit"
                )
                result.errors.append(
                    "Crawl response retention budget reached."
                )
                break
            responses.append(response)
            retained_bytes += len(response.content)

            if not 200 <= response.status_code < 300:
                continue

            if "text/html" not in endpoint.content_type.lower():
                continue

            endpoint.forms = HTMLParser.extract_forms(
                response.text,
                response.url,
                self.scope
            )

            links = HTMLParser.extract_links(
                response.text,
                response.url
            )

            for link in links:

                if not self.scope.is_allowed(link):
                    external.add(link)
                    continue

                normalized = self.scope.validate(link)

                if normalized in inventory:
                    continue

                if len(inventory) >= max_inventory:
                    if "inventory_limit" not in result.limits_reached:
                        result.limits_reached.append(
                            "inventory_limit"
                        )
                    break

                inventory[normalized] = Endpoint(
                    url=normalized,
                    depth=depth + 1,
                    discovered_from=response.url,
                    query_parameters=(
                        HTMLParser.extract_parameters(normalized)
                    )
                )

                if (
                    depth < settings.MAX_CRAWL_DEPTH
                    and self.should_crawl(normalized)
                ):
                    queue.append((normalized, depth + 1))

                elif depth >= settings.MAX_CRAWL_DEPTH:
                    if "depth_limit" not in result.limits_reached:
                        result.limits_reached.append("depth_limit")

        result.endpoints = list(inventory.values())
        result.external_links = len(external)

        logger.info(
            f"Crawl completed: {result.pages_crawled} pages"
        )

        return result, responses