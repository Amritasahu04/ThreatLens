from urllib.parse import urljoin, urlsplit, parse_qsl

from bs4 import BeautifulSoup

from backend.models.endpoint import (
    DiscoveredForm,
    FormField
)
from backend.scanner.scope import ScopeController


class HTMLParser:

    @staticmethod
    def extract_links(html: str, base_url: str) -> list[str]:
        soup = BeautifulSoup(html, "html.parser")

        links = set()

        for tag in soup.find_all("a", href=True):
            href = tag["href"].strip()

            if not href or href.startswith("#"):
                continue

            try:
                url = urljoin(base_url, href)

                if urlsplit(url).scheme in ("http", "https"):
                    links.add(url)

            except ValueError:
                continue

        return sorted(links)

    @staticmethod
    def extract_parameters(url: str) -> list[str]:
        query = urlsplit(url).query

        return sorted({
            name
            for name, _ in parse_qsl(
                query,
                keep_blank_values=True
            )
        })

    @staticmethod
    def extract_forms(
        html: str,
        page_url: str,
        scope: ScopeController
    ) -> list[DiscoveredForm]:

        soup = BeautifulSoup(html, "html.parser")
        forms = []

        for form in soup.find_all("form"):

            try:
                action = urljoin(
                    page_url,
                    form.get("action") or page_url
                )
            except ValueError:
                continue

            method = form.get("method", "GET").upper()
            fields = []

            for field in form.find_all(
                ["input", "textarea", "select", "button"]
            ):
                name = field.get("name")

                if not name:
                    continue

                field_type = field.get(
                    "type",
                    "text" if field.name == "input"
                    else field.name
                )

                fields.append(
                    FormField(
                        name=name,
                        field_type=field_type,
                        required=field.has_attr("required")
                    )
                )

            forms.append(
                DiscoveredForm(
                    page_url=page_url,
                    action=action,
                    method=method,
                    in_scope=scope.is_allowed(action),
                    fields=fields
                )
            )

        return forms