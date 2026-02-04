"""Base detector interface for VulnHunter."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional, Any

from vulnhunter.config import Config, Severity


@dataclass
class Vulnerability:
    """Represents a detected vulnerability."""

    vuln_type: str
    title: str
    description: str
    severity: Severity
    file_path: Path
    line_number: int
    column: int = 0
    end_line: Optional[int] = None
    end_column: Optional[int] = None
    code_snippet: str = ""
    recommendation: str = ""
    cwe_id: Optional[str] = None
    references: list[str] = field(default_factory=list)
    confidence: float = 1.0  # 0.0 to 1.0
    detector_name: str = ""
    extra: dict[str, Any] = field(default_factory=dict)
    suggested_fix: Optional[str] = None

    @property
    def location(self) -> str:
        """Return formatted location string."""
        return f"{self.file_path}:{self.line_number}:{self.column}"

    @property
    def severity_icon(self) -> str:
        """Return severity indicator."""
        icons = {
            Severity.CRITICAL: "[!!]",
            Severity.HIGH: "[!]",
            Severity.MEDIUM: "[~]",
            Severity.LOW: "[.]",
            Severity.INFO: "[i]",
        }
        return icons.get(self.severity, "[?]")

    def to_dict(self) -> dict[str, Any]:
        """Convert to dictionary for JSON serialization."""
        return {
            "vuln_type": self.vuln_type,
            "title": self.title,
            "description": self.description,
            "severity": self.severity.value,
            "file_path": str(self.file_path),
            "line_number": self.line_number,
            "column": self.column,
            "end_line": self.end_line,
            "end_column": self.end_column,
            "code_snippet": self.code_snippet,
            "recommendation": self.recommendation,
            "cwe_id": self.cwe_id,
            "references": self.references,
            "confidence": self.confidence,
            "detector_name": self.detector_name,
            "suggested_fix": self.suggested_fix,
        }


class BaseDetector(ABC):
    """
    Base class for vulnerability detectors.

    Detectors follow a two-phase approach:
    1. Static analysis: Fast pattern matching using AST/regex
    2. LLM analysis (optional): Deep contextual analysis of flagged code
    """

    # Override in subclasses
    name: str = "base"
    vuln_type: str = "unknown"
    description: str = "Base detector"

    def __init__(self, config: Optional[Config] = None):
        self.config = config or Config.from_env()

    @abstractmethod
    async def detect(self, file_info: Any) -> list[Vulnerability]:
        """
        Detect vulnerabilities in a file.

        Args:
            file_info: FileInfo object containing file content and metadata

        Returns:
            List of detected vulnerabilities
        """
        pass

    def _create_vulnerability(
        self,
        title: str,
        description: str,
        severity: Severity,
        file_path: Path,
        line_number: int,
        column: int = 0,
        code_snippet: str = "",
        recommendation: str = "",
        cwe_id: Optional[str] = None,
        confidence: float = 1.0,
        **extra: Any,
    ) -> Vulnerability:
        """Helper to create a Vulnerability with common fields filled in."""
        return Vulnerability(
            vuln_type=self.vuln_type,
            title=title,
            description=description,
            severity=severity,
            file_path=file_path,
            line_number=line_number,
            column=column,
            code_snippet=code_snippet,
            recommendation=recommendation,
            cwe_id=cwe_id,
            confidence=confidence,
            detector_name=self.name,
            extra=extra,
        )

    def _get_code_snippet(
        self,
        lines: list[str],
        line_number: int,
        context: int = 3,
    ) -> str:
        """Extract code snippet with context."""
        start = max(0, line_number - context - 1)
        end = min(len(lines), line_number + context)

        snippet_lines = []
        for i in range(start, end):
            line_num = i + 1
            marker = ">>> " if line_num == line_number else "    "
            snippet_lines.append(f"{marker}{line_num:4d} | {lines[i]}")

        return "\n".join(snippet_lines)
