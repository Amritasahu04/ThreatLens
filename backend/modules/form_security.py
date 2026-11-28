from urllib.parse import urlsplit, urljoin

from bs4 import BeautifulSoup

from backend.modules.base import BaseModule
from backend.models.finding import Severity


class FormSecurityModule(BaseModule):

    name = "form_security"
    description = "Analyzes security properties of HTML forms."
    category = "insecure_design"

    def is_applicable(self, response):

        return (
            self.enabled
            and self.is_html(response)
            and 200 <= response.status_code < 300
        )

    async def analyze(self, target, response):

        findings = []

        soup = BeautifulSoup(response.text, "html.parser")

        for index, form in enumerate(
            soup.find_all("form"), start=1
        ):

            password_fields = [
                field
                for field in form.find_all("input")
                if field.get("type", "").lower() == "password"
            ]

            if not password_fields:
                continue

            try:
                action = urljoin(
                    response.url,
                    form.get("action") or response.url
                )

                scheme = urlsplit(action).scheme

            except ValueError:
                continue

            method = form.get("method", "GET").upper()

            if method == "GET":

                findings.append(self.create_finding(
                    response,
                    title=f"Password Submitted via GET: Form {index}",
                    description=(
                        "A password form is configured "
                        "to use the GET method."
                    ),
                    severity=Severity.MEDIUM,
                    cwe_id="CWE-598",
                    impact=(
                        "Passwords may appear in URLs, "
                        "browser history or server logs."
                    ),
                    remediation=(
                        "Use POST over HTTPS for authentication."
                    ),
                    evidence=(
                        f"Password field in GET form {index}."
                    )
                ))

            if (
                scheme == "http"
                or urlsplit(response.url).scheme == "http"
            ):

                findings.append(self.create_finding(
                    response,
                    title=f"Insecure Password Form: Form {index}",
                    description=(
                        "A password form uses an insecure page "
                        "or submission destination."
                    ),
                    severity=Severity.MEDIUM,
                    cwe_id="CWE-319",
                    impact=(
                        "Credentials or authentication forms "
                        "may lack transport protection."
                    ),
                    remediation=(
                        "Serve authentication pages and form "
                        "destinations exclusively over HTTPS."
                    ),
                    evidence=(
                        f"HTTP transport observed in form {index}."
                    )
                ))

        return findings