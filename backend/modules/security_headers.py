from backend.modules.base import BaseModule
from backend.models.target import Target
from backend.models.finding import (
    Finding,
    Evidence,
    Severity,
    Confidence,
    VerificationStatus
)
from backend.scanner.http_client import ScanResponse


class SecurityHeadersModule(BaseModule):

    name = "security_headers"
    description = "Analyzes HTTP security headers."
    category = "security_misconfiguration"
    version = "1.0.0"

    def is_applicable(self, response: ScanResponse) -> bool:
        content_type = response.headers.get(
            "content-type", ""
        ).lower()

        return (
            self.enabled
            and "text/html" in content_type
            and 200 <= response.status_code < 300
        )

    async def analyze(
        self,
        target: Target,
        response: ScanResponse
    ) -> list[Finding]:

        findings = []

        if "content-security-policy" not in response.headers:
            findings.append(
                Finding(
                    title="Missing Content Security Policy",
                    description=(
                        "The HTTP response does not contain "
                        "a Content-Security-Policy header."
                    ),
                    category=self.category,
                    module=self.name,
                    url=response.url,
                    severity=Severity.LOW,
                    confidence=Confidence.HIGH,
                    verification_status=(
                        VerificationStatus.VERIFIED
                    ),
                    cwe_id="CWE-693",
                    evidence=[
                        Evidence(
                            description="CSP header absent.",
                            response_status=response.status_code
                        )
                    ],
                    impact=(
                        "Reduced browser-side protection "
                        "against content injection."
                    ),
                    remediation=(
                        "Implement an appropriate "
                        "Content-Security-Policy header."
                    )
                )
            )

        return findings