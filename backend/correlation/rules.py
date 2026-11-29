from dataclasses import dataclass


@dataclass(frozen=True)
class FindingPattern:

    module: str
    title: str
    prefix: bool = False

    def matches(self, finding) -> bool:

        if finding.module != self.module:
            return False

        if self.prefix:
            return finding.title.startswith(self.title)

        return finding.title == self.title


@dataclass(frozen=True)
class CorrelationRule:

    id: str
    title: str
    description: str
    priority: str

    patterns: tuple[FindingPattern, ...]
    remediation: tuple[str, ...]
    limitations: tuple[str, ...]

    same_cookie: bool = False


RULES = (

    CorrelationRule(
        id="TC-001",
        title="Reduced Browser Content Protection",
        description=(
            "Multiple browser content protection "
            "mechanisms are missing."
        ),
        priority="medium",
        patterns=(
            FindingPattern(
                "security_headers",
                "Missing Content Security Policy"
            ),
            FindingPattern(
                "browser_security",
                "Missing MIME Sniffing Protection"
            )
        ),
        remediation=(
            "Implement an appropriate Content Security Policy.",
            "Configure X-Content-Type-Options: nosniff."
        ),
        limitations=(
            "No content injection vulnerability has been verified.",
        )
    ),

    CorrelationRule(
        id="TC-002",
        title="Insufficient Authentication Transport Protection",
        description=(
            "Authentication forms and their page "
            "lack adequate transport protection."
        ),
        priority="high",
        patterns=(
            FindingPattern(
                "transport_security",
                "Unencrypted HTTP Connection"
            ),
            FindingPattern(
                "form_security",
                "Insecure Password Form:",
                prefix=True
            )
        ),
        remediation=(
            "Serve authentication pages over HTTPS.",
            "Ensure form destinations use HTTPS.",
            "Review production TLS configuration."
        ),
        limitations=(
            "No credentials were submitted or intercepted.",
            "Local development HTTP may be intentional."
        )
    ),

    CorrelationRule(
        id="TC-003",
        title="Incomplete Browser Security Policy",
        description=(
            "Content security and framing protections "
            "are both missing."
        ),
        priority="medium",
        patterns=(
            FindingPattern(
                "security_headers",
                "Missing Content Security Policy"
            ),
            FindingPattern(
                "browser_security",
                "Missing Clickjacking Protection"
            )
        ),
        remediation=(
            "Implement an application-specific CSP.",
            "Configure an appropriate frame-ancestors directive."
        ),
        limitations=(
            "The application may have other compensating controls.",
            "Exploitability has not been established."
        )
    ),

    CorrelationRule(
        id="TC-004",
        title="Incomplete Cookie Security Policy",
        description=(
            "Multiple security attributes are missing "
            "from the same cookie."
        ),
        priority="medium",
        patterns=(
            FindingPattern(
                "cookie_security",
                "Missing HttpOnly Attribute:",
                prefix=True
            ),
            FindingPattern(
                "cookie_security",
                "Missing or Invalid SameSite Attribute:",
                prefix=True
            )
        ),
        remediation=(
            "Enable HttpOnly where script access is unnecessary.",
            "Configure an appropriate SameSite policy.",
            "Review the purpose and sensitivity of the cookie."
        ),
        limitations=(
            "The cookie may not contain sensitive information.",
            "No session compromise has been demonstrated."
        ),
        same_cookie=True
    )
)