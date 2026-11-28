from http.cookies import SimpleCookie, CookieError
from urllib.parse import urlsplit

from backend.modules.base import BaseModule
from backend.models.finding import Severity


class CookieSecurityModule(BaseModule):

    name = "cookie_security"
    description = "Analyzes HTTP cookie security attributes."
    category = "session_security"

    async def analyze(self, target, response):

        findings = []

        for header in response.headers.get_list("set-cookie"):

            cookies = SimpleCookie()

            try:
                cookies.load(header)
            except CookieError:
                continue

            for name, cookie in cookies.items():

                checks = []

                if (
                    urlsplit(response.url).scheme == "https"
                    and not cookie["secure"]
                ):
                    checks.append((
                        "Missing Secure Attribute",
                        "CWE-614",
                        "Cookie may be transmitted over HTTP.",
                        "Enable the Secure attribute."
                    ))

                if not cookie["httponly"]:
                    checks.append((
                        "Missing HttpOnly Attribute",
                        "CWE-1004",
                        "Cookie may be accessible to scripts.",
                        "Enable HttpOnly for sensitive cookies."
                    ))

                if cookie["samesite"].lower() not in (
                    "strict", "lax", "none"
                ):
                    checks.append((
                        "Missing or Invalid SameSite Attribute",
                        "CWE-1275",
                        "Cross-site cookie behavior may be insecure.",
                        "Configure an appropriate SameSite policy."
                    ))

                for title, cwe, impact, remediation in checks:

                    findings.append(self.create_finding(
                        response,
                        title=f"{title}: {name}",
                        description=(
                            f"Cookie '{name}' lacks an expected "
                            "security attribute."
                        ),
                        severity=Severity.LOW,
                        cwe_id=cwe,
                        impact=impact,
                        remediation=remediation,
                        evidence=f"Cookie name: {name}"
                    ))

        return findings