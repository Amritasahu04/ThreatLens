from dataclasses import dataclass

from backend.models.remediation import RemediationEffort


@dataclass(frozen=True)
class RemediationRule:

    id: str
    module: str
    pattern: str

    title: str
    description: str

    effort: RemediationEffort

    instructions: tuple[str, ...]
    validation: tuple[str, ...]
    references: tuple[str, ...]


RULES = (

    RemediationRule(
        "TF-001",
        "security_headers",
        "Missing Content Security Policy",
        "Implement Content Security Policy",
        "Strengthen browser-side content restrictions.",
        RemediationEffort.MEDIUM,
        (
            "Inventory legitimate scripts and resources.",
            "Develop an application-specific CSP.",
            "Test using report-only mode before enforcement.",
            "Remove unnecessary unsafe directives."
        ),
        (
            "Verify the enforced CSP response header.",
            "Check browser console for policy violations.",
            "Confirm legitimate application features work."
        ),
        (
            "https://developer.mozilla.org/en-US/docs/Web/HTTP/CSP",
        )
    ),

    RemediationRule(
        "TF-002",
        "browser_security",
        "Missing Clickjacking Protection",
        "Configure framing restrictions",
        "Prevent unintended embedding of application pages.",
        RemediationEffort.LOW,
        (
            "Determine whether legitimate embedding is required.",
            "Configure CSP frame-ancestors.",
            "Use X-Frame-Options where appropriate."
        ),
        (
            "Inspect the framing protection headers.",
            "Verify permitted embedding still works."
        ),
        (
            "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/X-Frame-Options",
        )
    ),

    RemediationRule(
        "TF-003",
        "browser_security",
        "Missing MIME Sniffing Protection",
        "Enable MIME sniffing protection",
        "Prevent unintended interpretation of response content.",
        RemediationEffort.LOW,
        (
            "Set X-Content-Type-Options to nosniff.",
            "Ensure accurate Content-Type values."
        ),
        (
            "Confirm the nosniff header is present.",
            "Verify scripts and stylesheets load correctly."
        ),
        (
            "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/X-Content-Type-Options",
        )
    ),

    RemediationRule(
        "TF-004",
        "browser_security",
        "Missing HSTS Header",
        "Configure HTTP Strict Transport Security",
        "Enforce HTTPS for future browser connections.",
        RemediationEffort.MEDIUM,
        (
            "Verify reliable HTTPS deployment first.",
            "Introduce HSTS with a carefully chosen max-age.",
            "Review subdomain readiness before expanding policy."
        ),
        (
            "Inspect HSTS on HTTPS responses.",
            "Verify certificate validity.",
            "Confirm HTTPS works across affected services."
        ),
        (
            "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Strict-Transport-Security",
        )
    ),

    RemediationRule(
        "TF-005",
        "cookie_security",
        "Missing Secure Attribute:",
        "Protect cookies during transport",
        "Prevent sensitive cookies from using insecure transport.",
        RemediationEffort.LOW,
        (
            "Identify cookies that contain sensitive information.",
            "Enable Secure for production session cookies.",
            "Ensure the application uses HTTPS."
        ),
        (
            "Inspect Set-Cookie response headers.",
            "Verify normal authentication behavior."
        ),
        (
            "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Set-Cookie",
        )
    ),

    RemediationRule(
        "TF-006",
        "cookie_security",
        "Missing HttpOnly Attribute:",
        "Restrict script access to sensitive cookies",
        "Protect cookies that do not require JavaScript access.",
        RemediationEffort.LOW,
        (
            "Identify authentication and session cookies.",
            "Enable HttpOnly where script access is unnecessary.",
            "Review client-side authentication dependencies."
        ),
        (
            "Inspect HttpOnly cookie attributes.",
            "Test the application authentication flow."
        ),
        (
            "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Set-Cookie",
        )
    ),

    RemediationRule(
        "TF-007",
        "cookie_security",
        "Missing or Invalid SameSite Attribute:",
        "Configure cookie SameSite policies",
        "Apply appropriate cross-site cookie restrictions.",
        RemediationEffort.MEDIUM,
        (
            "Review legitimate cross-site authentication flows.",
            "Select an appropriate SameSite policy.",
            "Use Secure when SameSite=None is required.",
            "Maintain independent CSRF protections."
        ),
        (
            "Inspect the SameSite attribute.",
            "Test sign-in and cross-site integrations."
        ),
        (
            "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Set-Cookie",
        )
    ),

    RemediationRule(
        "TF-008",
        "information_disclosure",
        "Technology Version Disclosure:",
        "Reduce unnecessary technology disclosure",
        "Limit unnecessary software version information.",
        RemediationEffort.LOW,
        (
            "Review web server and framework headers.",
            "Remove unnecessary version details.",
            "Maintain an independent software patching process."
        ),
        (
            "Inspect public response headers.",
            "Verify application functionality."
        ),
        ()
    ),

    RemediationRule(
        "TF-009",
        "information_disclosure",
        "Potential Debug Information Exposure",
        "Disable production debug information",
        "Prevent internal diagnostic details appearing in responses.",
        RemediationEffort.MEDIUM,
        (
            "Disable production debug mode.",
            "Implement generic user-facing error responses.",
            "Keep detailed diagnostics in protected logs."
        ),
        (
            "Test controlled errors in a local environment.",
            "Verify public responses omit internal details."
        ),
        (
            "https://cwe.mitre.org/data/definitions/209.html",
        )
    ),

    RemediationRule(
        "TF-010",
        "transport_security",
        "Unencrypted HTTP Connection",
        "Deploy HTTPS",
        "Protect production traffic using encrypted transport.",
        RemediationEffort.HIGH,
        (
            "Configure TLS on the application or reverse proxy.",
            "Install a trusted certificate.",
            "Redirect production HTTP traffic to HTTPS.",
            "Review proxy and certificate renewal settings."
        ),
        (
            "Validate the TLS certificate.",
            "Verify production HTTP redirects.",
            "Confirm the application works over HTTPS."
        ),
        (
            "https://cwe.mitre.org/data/definitions/319.html",
        )
    ),

    RemediationRule(
        "TF-011",
        "transport_security",
        "Potential Mixed Content",
        "Eliminate insecure resource references",
        "Load application resources using HTTPS.",
        RemediationEffort.MEDIUM,
        (
            "Inventory HTTP resource references.",
            "Replace them with trusted HTTPS alternatives.",
            "Remove resources without secure alternatives."
        ),
        (
            "Inspect browser mixed-content warnings.",
            "Verify all required resources load correctly."
        ),
        (
            "https://developer.mozilla.org/en-US/docs/Web/Security/Mixed_content",
        )
    ),

    RemediationRule(
        "TF-012",
        "form_security",
        "Password Submitted via GET:",
        "Use secure authentication form methods",
        "Keep authentication credentials out of URLs.",
        RemediationEffort.MEDIUM,
        (
            "Change authentication forms to POST.",
            "Use HTTPS for the page and submission endpoint.",
            "Update backend request handling.",
            "Implement appropriate CSRF protections."
        ),
        (
            "Verify the form uses POST.",
            "Use synthetic credentials in local testing.",
            "Confirm credentials do not appear in URLs."
        ),
        (
            "https://cwe.mitre.org/data/definitions/598.html",
        )
    ),

    RemediationRule(
        "TF-013",
        "form_security",
        "Insecure Password Form:",
        "Secure authentication transport",
        "Protect authentication pages and form destinations.",
        RemediationEffort.HIGH,
        (
            "Serve authentication pages over HTTPS.",
            "Use HTTPS for all authentication destinations.",
            "Review session cookie protections.",
            "Ensure insecure production login routes are disabled."
        ),
        (
            "Inspect the page and form action schemes.",
            "Verify authentication over trusted TLS.",
            "Confirm insecure authentication routes are unavailable."
        ),
        (
            "https://cwe.mitre.org/data/definitions/319.html",
        )
    )
)


def get_rule(finding):

    for rule in RULES:

        if finding.module != rule.module:
            continue

        if rule.pattern.endswith(":"):

            if finding.title.startswith(rule.pattern):
                return rule

        elif finding.title == rule.pattern:
            return rule

    return None