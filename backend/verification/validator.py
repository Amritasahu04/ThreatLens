from urllib.parse import urlsplit

from backend.models.finding import Finding
from backend.models.verification import (
    ValidationCheck,
    EvidenceOutcome
)
from backend.scanner.http_client import ScanResponse


class EvidenceValidator:

    @staticmethod
    def check(
        rule: str,
        condition: bool,
        supported: str,
        contradicted: str
    ) -> ValidationCheck:

        return ValidationCheck(
            rule=rule,
            outcome=(
                EvidenceOutcome.SUPPORTS
                if condition
                else EvidenceOutcome.CONTRADICTS
            ),
            explanation=(
                supported if condition else contradicted
            )
        )

    def validate(
        self,
        finding: Finding,
        response: ScanResponse | None
    ) -> list[ValidationCheck]:

        checks = []

        if response is None:

            return [
                ValidationCheck(
                    rule="response_availability",
                    outcome=EvidenceOutcome.INSUFFICIENT,
                    explanation="Original response unavailable."
                )
            ]

        checks.append(self.check(
            "endpoint_match",
            finding.url == response.url,
            "Finding matches the response URL.",
            "Finding URL does not match the response URL."
        ))

        if finding.url != response.url:
            return checks

        headers = response.headers

        html_response = (
            "text/html" in headers.get(
                "content-type", ""
            ).lower()
        )

        successful_html = (
            html_response
            and 200 <= response.status_code < 300
        )

        key = (finding.module, finding.title)

        if key == (
            "security_headers",
            "Missing Content Security Policy"
        ):

            checks.append(self.check(
                "csp_validation",
                successful_html
                and "content-security-policy" not in headers,
                "CSP header absence independently confirmed.",
                "CSP absence is not supported for this response."
            ))

        elif key == (
            "browser_security",
            "Missing MIME Sniffing Protection"
        ):

            checks.append(self.check(
                "nosniff_validation",
                successful_html
                and headers.get(
                    "x-content-type-options", ""
                ).strip().lower() != "nosniff",
                "Valid nosniff protection was not detected.",
                "Reported MIME protection issue is unsupported."
            ))

        elif key == (
            "browser_security",
            "Missing HSTS Header"
        ):

            checks.append(self.check(
                "hsts_validation",
                successful_html
                and urlsplit(response.url).scheme == "https"
                and "strict-transport-security" not in headers,
                "HSTS header absence confirmed on HTTPS.",
                "Reported HSTS absence is unsupported."
            ))

        elif key == (
            "transport_security",
            "Unencrypted HTTP Connection"
        ):

            checks.append(self.check(
                "transport_validation",
                urlsplit(response.url).scheme == "http",
                "Unencrypted HTTP transport observed.",
                "The observed connection uses a different scheme."
            ))

        else:

            checks.append(
                ValidationCheck(
                    rule="verification_coverage",
                    outcome=EvidenceOutcome.INSUFFICIENT,
                    explanation=(
                        "No independent verification rule "
                        "is implemented for this finding type."
                    )
                )
            )

        return checks