from urllib.parse import urlsplit

from backend.modules.base import BaseModule
from backend.models.finding import Severity


class BrowserSecurityModule(BaseModule):

    name = "browser_security"
    description = "Checks browser-side security protections."
    category = "security_misconfiguration"

    def is_applicable(self, response):
        return (
            self.enabled
            and self.is_html(response)
            and 200 <= response.status_code < 300
        )

    async def analyze(self, target, response):

        findings = []
        headers = response.headers

        csp = headers.get("content-security-policy", "")

        directives = {
            item.strip().split()[0].lower()
            for item in csp.split(";")
            if item.strip()
        }

        if (
            headers.get("x-frame-options", "").upper()
            not in ("DENY", "SAMEORIGIN")
            and "frame-ancestors" not in directives
        ):
            findings.append(self.create_finding(
                response,
                title="Missing Clickjacking Protection",
                description="No recognized framing protection.",
                severity=Severity.LOW,
                cwe_id="CWE-1021",
                impact="Pages may be embedded by other websites.",
                remediation=(
                    "Configure CSP frame-ancestors "
                    "or X-Frame-Options."
                ),
                evidence="Framing protection not detected."
            ))

        if headers.get(
            "x-content-type-options", ""
        ).lower() != "nosniff":

            findings.append(self.create_finding(
                response,
                title="Missing MIME Sniffing Protection",
                description="The nosniff directive is absent.",
                severity=Severity.LOW,
                cwe_id="CWE-693",
                impact="Browsers may infer unintended content types.",
                remediation=(
                    "Set X-Content-Type-Options: nosniff."
                ),
                evidence="Valid nosniff header not detected."
            ))

        if (
            urlsplit(response.url).scheme == "https"
            and "strict-transport-security" not in headers
        ):
            findings.append(self.create_finding(
                response,
                title="Missing HSTS Header",
                description="HTTPS enforcement header is absent.",
                severity=Severity.LOW,
                cwe_id="CWE-319",
                impact="Future connections may use insecure HTTP.",
                remediation=(
                    "Configure Strict-Transport-Security "
                    "after validating HTTPS deployment."
                ),
                evidence="HSTS header absent on HTTPS response."
            ))

        return findings