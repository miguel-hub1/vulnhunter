"""Main scanning orchestrator for VulnHunter."""

from __future__ import annotations

import asyncio
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Optional, Type

from vulnhunter.config import Config, Severity
from vulnhunter.detectors.base import BaseDetector, Vulnerability
from vulnhunter.detectors.injection import InjectionDetector
from vulnhunter.detectors.secrets import SecretsDetector
from vulnhunter.detectors.insecure_config import InsecureConfigDetector
from vulnhunter.detectors.code_quality import CodeQualityDetector
from vulnhunter.utils.file_utils import FileWalker, FileInfo


@dataclass
class ScanStats:
    """Statistics from a scan."""

    files_scanned: int = 0
    files_skipped: int = 0
    total_lines: int = 0
    vulnerabilities_found: int = 0
    critical_count: int = 0
    high_count: int = 0
    medium_count: int = 0
    low_count: int = 0
    info_count: int = 0
    scan_duration_seconds: float = 0.0


@dataclass
class ScanResult:
    """Result of a vulnerability scan."""

    target_path: Path
    vulnerabilities: list[Vulnerability] = field(default_factory=list)
    stats: ScanStats = field(default_factory=ScanStats)
    scan_time: datetime = field(default_factory=datetime.now)
    config: Optional[Config] = None
    errors: list[str] = field(default_factory=list)

    @property
    def has_vulnerabilities(self) -> bool:
        return len(self.vulnerabilities) > 0

    @property
    def has_critical_or_high(self) -> bool:
        return any(
            v.severity in (Severity.CRITICAL, Severity.HIGH) for v in self.vulnerabilities
        )

    def get_by_severity(self, severity: Severity) -> list[Vulnerability]:
        return [v for v in self.vulnerabilities if v.severity == severity]

    def get_by_file(self, file_path: Path) -> list[Vulnerability]:
        return [v for v in self.vulnerabilities if v.file_path == file_path]

    def get_by_type(self, vuln_type: str) -> list[Vulnerability]:
        return [v for v in self.vulnerabilities if v.vuln_type == vuln_type]


class Scanner:
    """Main vulnerability scanner orchestrator."""

    # Default detectors to use
    DEFAULT_DETECTORS: list[Type[BaseDetector]] = [
        InjectionDetector,
        SecretsDetector,
        InsecureConfigDetector,
        CodeQualityDetector,
    ]

    def __init__(
        self,
        config: Optional[Config] = None,
        detectors: Optional[list[Type[BaseDetector]]] = None,
    ):
        self.config = config or Config.from_env()
        self._detector_classes = detectors or self.DEFAULT_DETECTORS
        self._detectors: list[BaseDetector] = []
        self._file_walker: Optional[FileWalker] = None

    def _init_detectors(self) -> None:
        """Initialize detector instances."""
        self._detectors = []
        for detector_class in self._detector_classes:
            detector = detector_class(config=self.config)
            # Filter by vuln_types if specified
            if self.config.scan.vuln_types:
                if detector.vuln_type in self.config.scan.vuln_types:
                    self._detectors.append(detector)
            else:
                self._detectors.append(detector)

    def _init_file_walker(self) -> None:
        """Initialize file walker."""
        self._file_walker = FileWalker(
            exclude_dirs=self.config.scan.exclude_dirs,
            include_extensions=self.config.scan.include_extensions,
            max_file_size=self.config.scan.max_file_size,
        )

    def scan(self, target: Path | str) -> ScanResult:
        """
        Perform a synchronous vulnerability scan.

        Args:
            target: Path to file or directory to scan

        Returns:
            ScanResult containing all findings
        """
        return asyncio.run(self.scan_async(target))

    async def scan_async(self, target: Path | str) -> ScanResult:
        """
        Perform an asynchronous vulnerability scan.

        Args:
            target: Path to file or directory to scan

        Returns:
            ScanResult containing all findings
        """
        import time

        start_time = time.time()
        target_path = Path(target).resolve()

        # Initialize components
        self._init_detectors()
        self._init_file_walker()

        result = ScanResult(
            target_path=target_path,
            config=self.config,
        )

        if not target_path.exists():
            result.errors.append(f"Target path does not exist: {target_path}")
            return result

        # Walk files and scan
        assert self._file_walker is not None

        for file_info in self._file_walker.walk(target_path):
            try:
                vulnerabilities = await self._scan_file(file_info)
                result.vulnerabilities.extend(vulnerabilities)
                result.stats.files_scanned += 1
                result.stats.total_lines += file_info.line_count
            except Exception as e:
                result.errors.append(f"Error scanning {file_info.path}: {e}")
                result.stats.files_skipped += 1

        # Calculate stats
        result.stats.vulnerabilities_found = len(result.vulnerabilities)
        result.stats.critical_count = len(result.get_by_severity(Severity.CRITICAL))
        result.stats.high_count = len(result.get_by_severity(Severity.HIGH))
        result.stats.medium_count = len(result.get_by_severity(Severity.MEDIUM))
        result.stats.low_count = len(result.get_by_severity(Severity.LOW))
        result.stats.info_count = len(result.get_by_severity(Severity.INFO))
        result.stats.scan_duration_seconds = time.time() - start_time

        return result

    async def _scan_file(self, file_info: FileInfo) -> list[Vulnerability]:
        """Scan a single file with all detectors."""
        vulnerabilities: list[Vulnerability] = []

        for detector in self._detectors:
            try:
                findings = await detector.detect(file_info)
                vulnerabilities.extend(findings)
            except Exception as e:
                # Log error but continue with other detectors
                if self.config.output.verbose:
                    print(f"Detector {detector.name} error on {file_info.path}: {e}")

        return vulnerabilities

    def get_detector_names(self) -> list[str]:
        """Get names of all registered detectors."""
        self._init_detectors()
        return [d.name for d in self._detectors]
