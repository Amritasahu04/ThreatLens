import re

from backend.modules.base import BaseModule
from backend.models.finding import Severity


class InformationDisclosureModule(BaseModule):

    name = "information_disclosure"
    description = "Detects observable information exposure."
    category = "information_disclosure"

    async def analyze(self, target, response):

        findings = []

        for header in ("server", "x-powered-by"):

            value = response.headers.get(header, "")

            if re.search(r"\d+\.\d+", value):

                findings.append(self.create_finding(
                    response,
                    title=f"Technology Version Disclosure: {header}",
                    description=(
                        "A response header exposes apparent "
                        "software version information."
                    ),
                    severity=Severity.INFO,
                    cwe_id="CWE-200",
                    impact=(
                        "Reveals information about the "
                        "application environment."
                    ),
                    remediation=(
                        "Remove unnecessary version information "
                        "from public response headers."
                    ),
                    evidence=f"Version pattern detected in {header}."
                ))

        if response.status_code >= 500 and self.is_html(response):

            patterns = (
                "Traceback (most recent call last)",
                "Stack trace:",
                "Werkzeug Debugger"
            )

            for pattern in patterns:

                if pattern.lower() in response.text.lower():

                    findings.append(self.create_finding(
                        response,
                        title="Potential Debug Information Exposure",
                        description=(
                            "An error response contains a "
                            "recognizable debugging indicator."
                        ),
                        severity=Severity.MEDIUM,
                        cwe_id="CWE-209",
                        impact=(
                            "Error details may reveal internal "
                            "application implementation."
                        ),
                        remediation=(
                            "Disable production debug mode and "
                            "return generic error responses."
                        ),
                        evidence=f"Debug indicator: {pattern}"
                    ))

                    break

        return findings