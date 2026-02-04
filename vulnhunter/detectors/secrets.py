"""Secrets and credentials detector for VulnHunter."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Optional

from vulnhunter.config import Severity
from vulnhunter.detectors.base import BaseDetector, Vulnerability


@dataclass
class SecretPattern:
    """Pattern for detecting secrets."""

    name: str
    pattern: re.Pattern[str]
    severity: Severity
    description: str
    cwe_id: str = "CWE-798"


class SecretsDetector(BaseDetector):
    """Detects hardcoded secrets, API keys, and credentials."""

    name = "secrets"
    vuln_type = "secrets"
    description = "Detects hardcoded secrets, API keys, passwords, and credentials"

    # Secret detection patterns
    PATTERNS: list[SecretPattern] = [
        # API Keys
        SecretPattern(
            name="AWS Access Key",
            pattern=re.compile(r'AKIA[0-9A-Z]{16}'),
            severity=Severity.CRITICAL,
            description="AWS Access Key ID found in code",
        ),
        SecretPattern(
            name="AWS Secret Key",
            pattern=re.compile(r'(?i)aws[_-]?secret[_-]?(?:access[_-]?)?key\s*[=:]\s*["\']?([A-Za-z0-9/+=]{40})["\']?'),
            severity=Severity.CRITICAL,
            description="AWS Secret Access Key found in code",
        ),
        SecretPattern(
            name="GitHub Token",
            pattern=re.compile(r'gh[pousr]_[A-Za-z0-9_]{36,}'),
            severity=Severity.HIGH,
            description="GitHub personal access token found in code",
        ),
        SecretPattern(
            name="GitHub OAuth",
            pattern=re.compile(r'gho_[A-Za-z0-9]{36}'),
            severity=Severity.HIGH,
            description="GitHub OAuth token found in code",
        ),
        SecretPattern(
            name="OpenAI API Key",
            pattern=re.compile(r'sk-[A-Za-z0-9]{48}'),
            severity=Severity.HIGH,
            description="OpenAI API key found in code",
        ),
        SecretPattern(
            name="Anthropic API Key",
            pattern=re.compile(r'sk-ant-[A-Za-z0-9-]{90,}'),
            severity=Severity.HIGH,
            description="Anthropic API key found in code",
        ),
        SecretPattern(
            name="Slack Token",
            pattern=re.compile(r'xox[baprs]-[0-9]{10,13}-[0-9]{10,13}[a-zA-Z0-9-]*'),
            severity=Severity.HIGH,
            description="Slack token found in code",
        ),
        SecretPattern(
            name="Stripe API Key",
            pattern=re.compile(r'sk_(?:live|test)_[A-Za-z0-9]{24,}'),
            severity=Severity.CRITICAL,
            description="Stripe API key found in code",
        ),
        SecretPattern(
            name="Google API Key",
            pattern=re.compile(r'AIza[0-9A-Za-z\-_]{35}'),
            severity=Severity.HIGH,
            description="Google API key found in code",
        ),
        SecretPattern(
            name="Private Key",
            pattern=re.compile(r'-----BEGIN (?:RSA |DSA |EC |OPENSSH )?PRIVATE KEY-----'),
            severity=Severity.CRITICAL,
            description="Private key found in code",
        ),
        SecretPattern(
            name="JWT Token",
            pattern=re.compile(r'eyJ[A-Za-z0-9-_=]+\.eyJ[A-Za-z0-9-_=]+\.[A-Za-z0-9-_.+/=]*'),
            severity=Severity.MEDIUM,
            description="JWT token found in code (may be a test token)",
        ),
        # Generic patterns
        SecretPattern(
            name="Generic API Key",
            pattern=re.compile(r'(?i)(?:api[_-]?key|apikey)\s*[=:]\s*["\']([A-Za-z0-9_\-]{20,})["\']'),
            severity=Severity.MEDIUM,
            description="Generic API key assignment found in code",
        ),
        SecretPattern(
            name="Generic Secret",
            pattern=re.compile(r'(?i)(?:secret|token)[_-]?(?:key)?\s*[=:]\s*["\']([A-Za-z0-9_\-]{16,})["\']'),
            severity=Severity.MEDIUM,
            description="Generic secret or token found in code",
        ),
        SecretPattern(
            name="Hardcoded Password",
            pattern=re.compile(r'(?i)(?:password|passwd|pwd)\s*[=:]\s*["\']([^"\']{8,})["\']'),
            severity=Severity.HIGH,
            description="Hardcoded password found in code",
            cwe_id="CWE-259",
        ),
        SecretPattern(
            name="Database URL with Password",
            pattern=re.compile(r'(?i)(?:postgres|mysql|mongodb|redis)://[^:]+:[^@]+@'),
            severity=Severity.HIGH,
            description="Database connection string with embedded credentials",
        ),
        SecretPattern(
            name="Basic Auth Header",
            pattern=re.compile(r'(?i)authorization["\']?\s*[=:]\s*["\']basic\s+[A-Za-z0-9+/=]+'),
            severity=Severity.MEDIUM,
            description="Basic authentication header with encoded credentials",
        ),
    ]

    # Allowlist patterns (test values, environment variable references)
    ALLOWLIST_PATTERNS = [
        re.compile(r'os\.(?:environ|getenv)'),
        re.compile(r'config\['),
        re.compile(r'settings\.'),
        re.compile(r'process\.env'),
        re.compile(r'(?i)\btest\b'),
        re.compile(r'(?i)\bexample\b'),
        re.compile(r'(?i)\bdemo\b'),
        re.compile(r'(?i)\bsample\b'),
        re.compile(r'(?i)\bplaceholder\b'),
        re.compile(r'(?i)xxx+'),
        re.compile(r'(?i)your[_-]'),
        re.compile(r'<[A-Z_]+>'),  # Placeholder like <API_KEY>
    ]

    async def detect(self, file_info: Any) -> list[Vulnerability]:
        """Detect secrets in a file."""
        vulnerabilities: list[Vulnerability] = []

        for line_num, line in enumerate(file_info.lines, start=1):
            # Skip comments
            stripped = line.strip()
            if stripped.startswith("#"):
                continue

            for secret_pattern in self.PATTERNS:
                matches = secret_pattern.pattern.finditer(line)

                for match in matches:
                    # Check against allowlist
                    if self._is_allowlisted(line, match.group(0)):
                        continue

                    # Get the matched value (either full match or first group)
                    matched_value = match.group(1) if match.lastindex else match.group(0)

                    # Skip very short matches for generic patterns
                    if len(matched_value) < 8:
                        continue

                    snippet = self._get_code_snippet(file_info.lines, line_num)

                    # Redact the secret in the description
                    redacted = self._redact_secret(matched_value)

                    vulnerabilities.append(
                        self._create_vulnerability(
                            title=f"{secret_pattern.name} detected",
                            description=(
                                f"{secret_pattern.description}. "
                                f"Value: {redacted}"
                            ),
                            severity=secret_pattern.severity,
                            file_path=file_info.path,
                            line_number=line_num,
                            column=match.start(),
                            code_snippet=snippet,
                            recommendation=(
                                "Remove hardcoded secrets from source code. "
                                "Use environment variables or a secrets manager instead. "
                                "If this secret has been committed, rotate it immediately."
                            ),
                            cwe_id=secret_pattern.cwe_id,
                            confidence=0.85,
                            secret_type=secret_pattern.name,
                        )
                    )

        return vulnerabilities

    def _is_allowlisted(self, line: str, matched: str) -> bool:
        """Check if the match should be allowlisted."""
        # Check line context
        for pattern in self.ALLOWLIST_PATTERNS:
            if pattern.search(line):
                return True

        # Check the matched value itself
        for pattern in self.ALLOWLIST_PATTERNS:
            if pattern.search(matched):
                return True

        return False

    def _redact_secret(self, secret: str, visible_chars: int = 4) -> str:
        """Redact a secret, showing only first few characters."""
        if len(secret) <= visible_chars * 2:
            return "*" * len(secret)
        return secret[:visible_chars] + "*" * (len(secret) - visible_chars * 2) + secret[-visible_chars:]
