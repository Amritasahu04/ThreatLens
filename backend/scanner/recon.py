from backend.models.recon import ReconResult

from backend.scanner.scope import ScopeController
from backend.scanner.http_client import (
    AsyncHTTPClient,
    ScanResponse
)
from backend.scanner.crawler import WebCrawler
from backend.scanner.fingerprint import (
    TechnologyFingerprinter
)


class ReconEngine:

    def __init__(
        self,
        scope: ScopeController,
        client: AsyncHTTPClient
    ):
        self.crawler = WebCrawler(scope, client)
        self.fingerprinter = TechnologyFingerprinter()

    async def run(
        self,
        url: str
    ) -> tuple[ReconResult, list[ScanResponse]]:

        result, responses = await self.crawler.crawl(url)

        technologies = {}

        for response in responses:

            detected = self.fingerprinter.detect(response)

            for technology in detected:

                key = (
                    technology.name.lower(),
                    technology.category.lower()
                )

                if key not in technologies:
                    technologies[key] = technology

                else:
                    existing = technologies[key]

                    existing.evidence = sorted(set(
                        existing.evidence
                        + technology.evidence
                    ))

        result.technologies = list(
            technologies.values()
        )

        return result, responses