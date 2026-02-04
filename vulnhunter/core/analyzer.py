"""LLM-powered code analyzer for VulnHunter."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Optional, Any

from vulnhunter.config import Config, Severity
from vulnhunter.detectors.base import Vulnerability
from vulnhunter.llm.client import LLMClient


@dataclass
class AnalysisResult:
    """Result of LLM vulnerability analysis."""

    is_vulnerable: bool
    confidence: float
    severity: Severity
    title: str
    description: str
    attack_scenario: str
    recommendation: str
    cwe_id: Optional[str] = None
    raw_response: Optional[dict[str, Any]] = None


class Analyzer:
    """LLM-powered code analyzer for deep vulnerability analysis."""

    def __init__(self, config: Optional[Config] = None):
        self.config = config or Config.from_env()
        self._llm_client: Optional[LLMClient] = None

    @property
    def llm_client(self) -> LLMClient:
        """Get LLM client, initializing if needed."""
        if self._llm_client is None:
            self._llm_client = LLMClient(self.config)
        return self._llm_client

    def is_available(self) -> bool:
        """Check if LLM analysis is available."""
        return self.llm_client.is_available()

    async def analyze_vulnerability(
        self,
        vulnerability: Vulnerability,
        extended_context: Optional[str] = None,
    ) -> Optional[AnalysisResult]:
        """
        Perform deep analysis of a potential vulnerability using LLM.

        Args:
            vulnerability: The detected vulnerability to analyze
            extended_context: Additional code context if available

        Returns:
            AnalysisResult or None if analysis fails
        """
        code_to_analyze = extended_context or vulnerability.code_snippet

        result = await self.llm_client.analyze_vulnerability(
            code=code_to_analyze,
            file_path=str(vulnerability.file_path),
            detection_type=vulnerability.vuln_type,
            line_number=vulnerability.line_number,
            function_context=vulnerability.extra.get("function_name", "unknown"),
        )

        if not result:
            return None

        # Parse severity
        severity_str = result.get("severity", "medium").lower()
        severity_map = {
            "critical": Severity.CRITICAL,
            "high": Severity.HIGH,
            "medium": Severity.MEDIUM,
            "low": Severity.LOW,
            "info": Severity.INFO,
        }
        severity = severity_map.get(severity_str, Severity.MEDIUM)

        return AnalysisResult(
            is_vulnerable=result.get("is_vulnerable", False),
            confidence=result.get("confidence", 0.5),
            severity=severity,
            title=result.get("title", vulnerability.title),
            description=result.get("description", vulnerability.description),
            attack_scenario=result.get("attack_scenario", ""),
            recommendation=result.get("recommendation", vulnerability.recommendation),
            cwe_id=result.get("cwe_id"),
            raw_response=result,
        )

    async def refine_vulnerability(
        self,
        vulnerability: Vulnerability,
        extended_context: Optional[str] = None,
    ) -> Vulnerability:
        """
        Refine a vulnerability with LLM analysis.

        Updates the vulnerability with more accurate information from LLM analysis.
        Returns the original vulnerability if analysis fails.
        """
        analysis = await self.analyze_vulnerability(vulnerability, extended_context)

        if not analysis:
            return vulnerability

        if not analysis.is_vulnerable:
            # LLM determined this is a false positive
            vulnerability.confidence = 0.1
            vulnerability.extra["llm_false_positive"] = True
            return vulnerability

        # Update vulnerability with LLM analysis
        vulnerability.title = analysis.title
        vulnerability.description = analysis.description
        vulnerability.severity = analysis.severity
        vulnerability.recommendation = analysis.recommendation
        vulnerability.confidence = analysis.confidence

        if analysis.cwe_id:
            vulnerability.cwe_id = analysis.cwe_id

        if analysis.attack_scenario:
            vulnerability.extra["attack_scenario"] = analysis.attack_scenario

        vulnerability.extra["llm_analyzed"] = True

        return vulnerability

    async def assess_severity(
        self,
        vulnerability: Vulnerability,
    ) -> Severity:
        """
        Use LLM to assess vulnerability severity.

        Returns the assessed severity or the original if assessment fails.
        """
        result = await self.llm_client.assess_severity(
            vuln_type=vulnerability.vuln_type,
            description=vulnerability.description,
            code_context=vulnerability.code_snippet,
            function_name=vulnerability.extra.get("function_name", "unknown"),
        )

        if not result:
            return vulnerability.severity

        severity_str = result.get("severity", "medium").lower()
        severity_map = {
            "critical": Severity.CRITICAL,
            "high": Severity.HIGH,
            "medium": Severity.MEDIUM,
            "low": Severity.LOW,
            "info": Severity.INFO,
        }

        return severity_map.get(severity_str, vulnerability.severity)
