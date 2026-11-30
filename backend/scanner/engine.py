import asyncio
from datetime import datetime, timezone
from backend.correlation.engine import ThreatChain
from backend.core.logger import logger
from backend.core.exceptions import ScanError
from backend.models.tracking import ModuleCoverage
from backend.models.target import Target
from backend.models.finding import Finding
from backend.models.scan import ScanResult, ScanStatus
from backend.remediation.engine import ThreatFix
from backend.modules.base import BaseModule
from backend.modules.registry import ModuleRegistry

from backend.scanner.scope import ScopeController
from backend.scanner.http_client import (
    AsyncHTTPClient,
    ScanResponse
)
from backend.scanner.recon import ReconEngine

from backend.verification.engine import ThreatVerify
from backend.graph.engine import ThreatMap

class ScannerEngine:

    def __init__(
        self,
        load_defaults: bool = False,
        enable_verification: bool = True,
        enable_mapping: bool = True,
        enable_correlation: bool = True,
        enable_remediation: bool = True
    ):

        self.modules: dict[str, BaseModule] = {}

        self.enable_verification = enable_verification
        self.enable_mapping = enable_mapping
        self.enable_correlation = enable_correlation
        self.enable_remediation = enable_remediation

        self.verifier = ThreatVerify()
        self.mapper = ThreatMap()
        self.correlator = ThreatChain()
        self.remediator = ThreatFix()

        if load_defaults:
            for module in ModuleRegistry.get_modules():
                self.register_module(module)
    
    def register_module(self, module: BaseModule):

        if not isinstance(module, BaseModule):
            raise TypeError("Invalid detection module.")

        if module.name in self.modules:
            raise ValueError(
                f"Module '{module.name}' already registered."
            )

        self.modules[module.name] = module

        logger.info(f"Module registered: {module.name}")

    def unregister_module(self, name: str):

        self.modules.pop(name, None)

    def list_modules(self) -> list[dict]:

        return [
            module.metadata()
            for module in self.modules.values()
        ]

    @staticmethod
    def deduplicate(
        findings: list[Finding]
    ) -> list[Finding]:

        unique = {}

        for finding in findings:

            key = (
                finding.module,
                finding.title,
                finding.url,
                finding.cwe_id
            )

            if key not in unique:
                unique[key] = finding

        return list(unique.values())

    async def analyze_response(
        self,
        target: Target,
        response: ScanResponse,
        result: ScanResult
    ):

        for module in list(self.modules.values()):

            try:
                if not module.is_applicable(response):
                    continue

                findings = await asyncio.wait_for(
                    module.analyze(target, response),
                    timeout=10.0
                )

                result.findings.extend(findings)

                if 200 <= response.status_code < 300:

                    result.module_coverage.append(
                        ModuleCoverage(
                            url=response.url,
                            module=module.name,
                            version=module.version
                        )
                    )

            except Exception as exc:

                result.errors.append(
                    f"{module.name}: {type(exc).__name__}"
                )

                logger.warning(
                    f"Module failed: {module.name}"
                )

    async def scan(
        self,
        target: Target,
        crawl: bool = False
    ) -> ScanResult:

        result = ScanResult(target=target)

        result.status = ScanStatus.RUNNING
        result.started_at = datetime.now(timezone.utc)

        logger.info(f"Scan initialized: {result.id}")

        client = None

        try:
            scope = ScopeController(target)

            async with AsyncHTTPClient(scope) as client:

                if crawl:

                    recon_engine = ReconEngine(
                        scope,
                        client
                    )

                    recon, responses = await recon_engine.run(
                        target.url
                    )

                    result.recon = recon

                    result.endpoints_discovered = [
                        endpoint.url
                        for endpoint in recon.endpoints
                    ]

                    result.errors.extend(recon.errors)

                    if not responses:
                        raise ScanError(
                            "No target pages were retrieved."
                        )

                else:

                    response = await client.get(target.url)

                    responses = [response]

                    result.endpoints_discovered.append(
                        response.url
                    )

                for response in responses:

                    await self.analyze_response(
                        target,
                        response,
                        result
                    )

                result.findings = self.deduplicate(
                    result.findings
                )

                if self.enable_verification:

                    logger.info("ThreatVerify initialized")

                    result.findings = self.verifier.verify_all(
                        result.findings,
                        responses
                    )

                    result.verification_summary = (
                        self.verifier.summarize(
                            result.findings
                        )
                    )

                    logger.info(
                        "ThreatVerify completed"
                    )

                if self.enable_mapping:

                    logger.info("ThreatMap initialized")

                    result.attack_surface = (
                        self.mapper.generate(result)
                    )

                    logger.info("ThreatMap completed")
                if self.enable_correlation:

                    logger.info("ThreatChain initialized")

                    result.correlation = (
                        self.correlator.analyze(result)
                    )

                    logger.info("ThreatChain completed")
                
                if self.enable_remediation:

                    logger.info("ThreatFix initialized")

                    result.remediation = (
                        self.remediator.generate(result)
                    )

                    logger.info("ThreatFix completed")
                result.status = ScanStatus.COMPLETED

        except asyncio.CancelledError:

            result.status = ScanStatus.CANCELLED

            logger.warning("Scan cancelled")

            raise

        except Exception as exc:

            result.status = ScanStatus.FAILED
            result.errors.append(str(exc))

            logger.error(
                f"Scan failed: {type(exc).__name__}"
            )

        finally:

            if client is not None:
                result.requests_sent = client.requests_sent

            result.completed_at = datetime.now(timezone.utc)

            logger.info(
                f"Scan finished: {result.status.value}"
            )

        return result