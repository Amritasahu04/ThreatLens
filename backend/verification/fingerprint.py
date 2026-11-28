import hashlib
import json

from urllib.parse import urlsplit, parse_qsl

from backend.models.finding import Finding


class FindingFingerprinter:

    @staticmethod
    def generate(finding: Finding) -> str:

        parsed = urlsplit(finding.url)

        port = parsed.port or (
            443 if parsed.scheme == "https" else 80
        )

        parameters = sorted({
            name
            for name, _ in parse_qsl(
                parsed.query,
                keep_blank_values=True
            )
        })

        identity = {
            "module": finding.module,
            "title": finding.title,
            "cwe": finding.cwe_id or "",
            "scheme": parsed.scheme.lower(),
            "hostname": (parsed.hostname or "").lower(),
            "port": port,
            "path": parsed.path or "/",
            "parameters": parameters
        }

        serialized = json.dumps(
            identity,
            sort_keys=True,
            separators=(",", ":")
        )

        return hashlib.sha256(
            serialized.encode("utf-8")
        ).hexdigest()