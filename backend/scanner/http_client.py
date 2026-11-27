import asyncio
import time
from dataclasses import dataclass
from urllib.parse import urlsplit

import httpx

from backend.core.config import settings
from backend.core.exceptions import (
    RequestError,
    ScanTimeoutError,
    ResponseTooLargeError,
    ScopeViolationError
)
from backend.scanner.scope import ScopeController


@dataclass
class ScanResponse:
    url: str
    status_code: int
    headers: httpx.Headers
    content: bytes
    elapsed: float

    @property
    def text(self) -> str:
        return self.content.decode("utf-8", errors="replace")


class AsyncHTTPClient:
    """Controlled HTTP client for local security testing."""

    def __init__(self, scope: ScopeController):
        self.scope = scope

        self.semaphore = asyncio.Semaphore(
            settings.MAX_CONCURRENT_REQUESTS
        )

        self.rate_lock = asyncio.Lock()
        self.last_request_time = 0.0
        self.requests_sent = 0

        self.client = None

    async def __aenter__(self):
        self.client = httpx.AsyncClient(
            timeout=settings.REQUEST_TIMEOUT,
            verify=settings.VERIFY_SSL,
            follow_redirects=False,
            trust_env=False,
            headers={
                "User-Agent": settings.USER_AGENT,
                "Accept-Encoding": "identity"
            }
        )

        return self

    async def __aexit__(self, exc_type, exc, traceback):
        if self.client is not None:
            await self.client.aclose()
            self.client = None

    def validate_destination(self, url: str) -> str:
        url = self.scope.validate(url)
        hostname = urlsplit(url).hostname

        # Restrict initial development to local test targets.
        if hostname not in ("127.0.0.1", "::1"):
            raise ScopeViolationError(
                "Only loopback test targets are enabled."
            )

        return url

    async def _wait_for_rate_limit(self):
        async with self.rate_lock:
            interval = 1 / settings.REQUESTS_PER_SECOND

            elapsed = time.monotonic() - self.last_request_time
            delay = interval - elapsed

            if delay > 0:
                await asyncio.sleep(delay)

            self.last_request_time = time.monotonic()

    async def request(
        self,
        url: str,
        method: str = "GET"
    ) -> ScanResponse:

        if self.client is None:
            raise RequestError("HTTP client is not initialized.")

        method = method.upper()

        if method not in ("GET", "HEAD", "OPTIONS"):
            raise RequestError("Unsupported request method.")

        current_url = self.validate_destination(url)

        try:
            for redirect in range(settings.MAX_REDIRECTS + 1):

                async with self.semaphore:
                    await self._wait_for_rate_limit()

                    start = time.monotonic()
                    self.requests_sent += 1

                    async with asyncio.timeout(
                        settings.REQUEST_TIMEOUT
                    ):
                        async with self.client.stream(
                            method,
                            current_url
                        ) as response:

                            location = response.headers.get(
                                "location"
                            )

                            if (
                                settings.FOLLOW_REDIRECTS
                                and response.status_code
                                in (301, 302, 303, 307, 308)
                                and location
                            ):
                                if redirect >= settings.MAX_REDIRECTS:
                                    raise RequestError(
                                        "Maximum redirects exceeded."
                                    )

                                current_url = self.validate_destination(
                                    self.scope.resolve(
                                        current_url,
                                        location
                                    )
                                )

                                continue

                            encoding = response.headers.get(
                                "content-encoding", "identity"
                            ).lower()

                            if encoding not in ("", "identity"):
                                raise RequestError(
                                    "Compressed responses are disabled."
                                )

                            body = bytearray()

                            async for chunk in response.aiter_raw():
                                if (
                                    len(body) + len(chunk)
                                    > settings.MAX_RESPONSE_SIZE
                                ):
                                    raise ResponseTooLargeError(
                                        "Response exceeds size limit."
                                    )

                                body.extend(chunk)

                            return ScanResponse(
                                url=str(response.url),
                                status_code=response.status_code,
                                headers=response.headers,
                                content=bytes(body),
                                elapsed=time.monotonic() - start
                            )

        except (httpx.TimeoutException, TimeoutError) as exc:
            raise ScanTimeoutError(
                "HTTP request timed out."
            ) from exc

        except httpx.HTTPError as exc:
            raise RequestError(
                "HTTP communication failed."
            ) from exc

        raise RequestError("Request could not be completed.")

    async def get(self, url: str) -> ScanResponse:
        return await self.request(url, "GET")

    async def head(self, url: str) -> ScanResponse:
        return await self.request(url, "HEAD")

    async def options(self, url: str) -> ScanResponse:
        return await self.request(url, "OPTIONS")