from urllib.parse import urlsplit, urljoin

from bs4 import BeautifulSoup

from backend.modules.base import BaseModule
from backend.models.finding import Severity


class TransportSecurityModule(BaseModule):

    name = "transport_security"
    description = "Analyzes insecure transport indicators."
    category = "cryptographic_failures"

    async def analyze(self, target, response):

        findings = []
        scheme = urlsplit(response.url).scheme

        if scheme == "http":

            findings.append(self.create_finding(
                response,
                title="Unencrypted HTTP Connection",
                description="The endpoint was retrieved using HTTP.",
                severity=Severity.INFO,
                cwe_id="CWE-319",
                impact=(
                    "HTTP does not provide transport encryption."
                ),
                remediation=(
                    "Use HTTPS for production applications, "
                    "particularly sensitive endpoints."
                ),
                evidence="HTTP URL scheme observed."
            ))

        if scheme != "https" or not self.is_html(response):
            return findings

        soup = BeautifulSoup(response.text, "html.parser")

        resources = {
            "script": "src",
            "iframe": "src",
            "img": "src",
            "link": "href"
        }

        insecure_count = 0

        for tag_name, attribute in resources.items():

            for tag in soup.find_all(tag_name):

                if tag_name == "link":
                    if "stylesheet" not in tag.get("rel", []):
                        continue

                source = tag.get(attribute)

                if not source:
                    continue

                try:
                    url = urljoin(response.url, source)

                    if urlsplit(url).scheme == "http":
                        insecure_count += 1

                except ValueError:
                    continue

        if insecure_count:

            findings.append(self.create_finding(
                response,
                title="Potential Mixed Content",
                description=(
                    "An HTTPS page references insecure "
                    "HTTP resources."
                ),
                severity=Severity.LOW,
                cwe_id="CWE-319",
                impact=(
                    "Resources may be blocked, upgraded or "
                    "loaded without transport encryption."
                ),
                remediation="Serve all page resources over HTTPS.",
                evidence=(
                    f"{insecure_count} HTTP resource references."
                )
            ))

        return findings