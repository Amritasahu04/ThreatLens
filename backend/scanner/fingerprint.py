from bs4 import BeautifulSoup

from backend.models.recon import Technology
from backend.scanner.http_client import ScanResponse


class TechnologyFingerprinter:

    def detect(
        self,
        response: ScanResponse
    ) -> list[Technology]:

        technologies = []

        server = response.headers.get("server")

        if server:
            technologies.append(
                Technology(
                    name=server.split("/")[0].strip(),
                    category="Web Server",
                    confidence="medium",
                    evidence=["Server response header"]
                )
            )

        powered_by = response.headers.get("x-powered-by")

        if powered_by:
            technologies.append(
                Technology(
                    name=powered_by.split("/")[0].strip(),
                    category="Backend Technology",
                    confidence="medium",
                    evidence=["X-Powered-By response header"]
                )
            )

        content_type = response.headers.get(
            "content-type", ""
        ).lower()

        if "text/html" not in content_type:
            return technologies

        soup = BeautifulSoup(
            response.text,
            "html.parser"
        )

        generator = soup.find(
            "meta",
            attrs={"name": "generator"}
        )

        if generator and generator.get("content"):
            technologies.append(
                Technology(
                    name=generator["content"][:100],
                    category="Application Generator",
                    confidence="medium",
                    evidence=["HTML generator metadata"]
                )
            )

        signatures = {
            "React": ("react.js", "react.min.js", "react-dom"),
            "Vue.js": ("vue.js", "vue.min.js", "vue.global"),
            "Angular": ("angular.js", "angular.min.js"),
            "jQuery": ("jquery.js", "jquery.min.js"),
            "Swagger UI": ("swagger-ui",)
        }

        scripts = [
            tag.get("src", "").lower()
            for tag in soup.find_all("script", src=True)
        ]

        for name, patterns in signatures.items():
            if any(
                pattern in script
                for script in scripts
                for pattern in patterns
            ):
                technologies.append(
                    Technology(
                        name=name,
                        category="Frontend Library",
                        confidence="medium",
                        evidence=["Matching script filename"]
                    )
                )

        return technologies