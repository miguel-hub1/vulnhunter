"""Insecure configuration detector for VulnHunter."""

from __future__ import annotations

import re
from typing import Any

from vulnhunter.config import Severity
from vulnhunter.detectors.base import BaseDetector, Vulnerability
from vulnhunter.utils.code_parser import CodeParser


class InsecureConfigDetector(BaseDetector):
    """Detects insecure configurations and settings."""

    name = "insecure_config"
    vuln_type = "insecure_config"
    description = "Detects insecure configurations, debug modes, weak crypto, and permissive settings"

    # Debug mode patterns
    DEBUG_PATTERNS = [
        (re.compile(r'(?i)\bDEBUG\s*=\s*True\b'), "Debug mode enabled"),
        (re.compile(r'(?i)app\.debug\s*=\s*True'), "Flask debug mode enabled"),
        (re.compile(r'(?i)\.run\s*\([^)]*debug\s*=\s*True'), "Debug mode in server run"),
        (re.compile(r'(?i)TEMPLATE_DEBUG\s*=\s*True'), "Django template debug enabled"),
    ]

    # Weak cryptography patterns
    WEAK_CRYPTO = {
        "md5": ("MD5 hash function", "CWE-327"),
        "sha1": ("SHA1 hash function", "CWE-328"),
        "des": ("DES encryption", "CWE-327"),
        "rc4": ("RC4 encryption", "CWE-327"),
        "ecb": ("ECB mode encryption", "CWE-327"),
    }

    # Insecure SSL/TLS patterns
    SSL_PATTERNS = [
        (re.compile(r'verify\s*=\s*False'), "SSL verification disabled"),
        (re.compile(r'(?i)ssl[_.]?verify\s*=\s*False'), "SSL verification disabled"),
        (re.compile(r'CERT_NONE'), "Certificate validation disabled"),
        (re.compile(r'check_hostname\s*=\s*False'), "Hostname checking disabled"),
    ]

    # CORS patterns
    CORS_PATTERNS = [
        (re.compile(r'(?i)Access-Control-Allow-Origin["\']?\s*[=:]\s*["\']\*["\']'), "Permissive CORS (*)"),
        (re.compile(r'(?i)CORS_ALLOW_ALL_ORIGINS\s*=\s*True'), "Django CORS allows all origins"),
        (re.compile(r'(?i)CORS\s*\(\s*app\s*\)'), "CORS enabled without restrictions"),
    ]

    # Binding to all interfaces
    BIND_PATTERNS = [
        (re.compile(r'\.run\s*\([^)]*host\s*=\s*["\']0\.0\.0\.0["\']'), "Server binds to all interfaces"),
        (re.compile(r'bind\s*=\s*["\']0\.0\.0\.0'), "Service binds to all interfaces"),
    ]

    # Hardcoded secrets in configs
    SECRET_KEY_PATTERNS = [
        (re.compile(r'(?i)SECRET_KEY\s*=\s*["\'][^"\']{8,}["\']'), "Hardcoded secret key"),
    ]

    async def detect(self, file_info: Any) -> list[Vulnerability]:
        """Detect insecure configurations in a file."""
        vulnerabilities: list[Vulnerability] = []

        parser = CodeParser(file_info.content, file_info.path)

        # Check debug mode
        vulnerabilities.extend(self._detect_debug_mode(file_info))

        # Check weak cryptography
        vulnerabilities.extend(self._detect_weak_crypto(parser, file_info))

        # Check SSL/TLS issues
        vulnerabilities.extend(self._detect_ssl_issues(file_info))

        # Check CORS issues
        vulnerabilities.extend(self._detect_cors_issues(file_info))

        # Check binding issues
        vulnerabilities.extend(self._detect_binding_issues(file_info))

        # Check secret key issues
        vulnerabilities.extend(self._detect_secret_key_issues(file_info))

        return vulnerabilities

    def _detect_debug_mode(self, file_info: Any) -> list[Vulnerability]:
        """Detect debug mode enabled in production code."""
        vulnerabilities: list[Vulnerability] = []

        for line_num, line in enumerate(file_info.lines, start=1):
            for pattern, description in self.DEBUG_PATTERNS:
                if pattern.search(line):
                    snippet = self._get_code_snippet(file_info.lines, line_num)

                    vulnerabilities.append(
                        self._create_vulnerability(
                            title=description,
                            description=(
                                f"{description}. Debug mode can expose sensitive "
                                "information, enable dangerous features, and should "
                                "never be enabled in production."
                            ),
                            severity=Severity.HIGH,
                            file_path=file_info.path,
                            line_number=line_num,
                            column=0,
                            code_snippet=snippet,
                            recommendation=(
                                "Use environment variables to control debug mode. "
                                "Example: DEBUG = os.getenv('DEBUG', 'False').lower() == 'true'"
                            ),
                            cwe_id="CWE-489",
                            confidence=0.9,
                        )
                    )

        return vulnerabilities

    def _detect_weak_crypto(
        self, parser: CodeParser, file_info: Any
    ) -> list[Vulnerability]:
        """Detect use of weak cryptographic algorithms."""
        vulnerabilities: list[Vulnerability] = []

        # Check imports
        imports = parser.find_imports()
        for module, alias, line_num in imports:
            module_lower = module.lower()
            for weak_algo, (description, cwe_id) in self.WEAK_CRYPTO.items():
                if weak_algo in module_lower:
                    snippet = self._get_code_snippet(file_info.lines, line_num)

                    vulnerabilities.append(
                        self._create_vulnerability(
                            title=f"Weak cryptography: {description}",
                            description=(
                                f"Import of {description} detected. "
                                f"This algorithm is cryptographically weak and should "
                                f"not be used for security-sensitive operations."
                            ),
                            severity=Severity.MEDIUM,
                            file_path=file_info.path,
                            line_number=line_num,
                            column=0,
                            code_snippet=snippet,
                            recommendation=(
                                "Use strong cryptographic algorithms: "
                                "SHA-256 or SHA-3 for hashing, AES-GCM for encryption."
                            ),
                            cwe_id=cwe_id,
                            confidence=0.8,
                            algorithm=weak_algo,
                        )
                    )

        # Check function calls
        for weak_algo, (description, cwe_id) in self.WEAK_CRYPTO.items():
            calls = parser.find_calls({weak_algo, f"hashlib.{weak_algo}"})
            for call in calls:
                snippet = self._get_code_snippet(file_info.lines, call.line_number)

                vulnerabilities.append(
                    self._create_vulnerability(
                        title=f"Weak cryptography: {description}",
                        description=(
                            f"Use of {description} detected. "
                            f"This algorithm is cryptographically weak."
                        ),
                        severity=Severity.MEDIUM,
                        file_path=file_info.path,
                        line_number=call.line_number,
                        column=call.column,
                        code_snippet=snippet,
                        recommendation="Use SHA-256 or SHA-3 instead.",
                        cwe_id=cwe_id,
                        confidence=0.85,
                        algorithm=weak_algo,
                    )
                )

        return vulnerabilities

    def _detect_ssl_issues(self, file_info: Any) -> list[Vulnerability]:
        """Detect SSL/TLS security issues."""
        vulnerabilities: list[Vulnerability] = []

        for line_num, line in enumerate(file_info.lines, start=1):
            for pattern, description in self.SSL_PATTERNS:
                if pattern.search(line):
                    snippet = self._get_code_snippet(file_info.lines, line_num)

                    vulnerabilities.append(
                        self._create_vulnerability(
                            title=description,
                            description=(
                                f"{description}. This allows man-in-the-middle attacks "
                                "and should only be used in development/testing."
                            ),
                            severity=Severity.HIGH,
                            file_path=file_info.path,
                            line_number=line_num,
                            column=0,
                            code_snippet=snippet,
                            recommendation=(
                                "Enable SSL certificate verification in production. "
                                "Use verify=True and ensure valid certificates."
                            ),
                            cwe_id="CWE-295",
                            confidence=0.9,
                        )
                    )

        return vulnerabilities

    def _detect_cors_issues(self, file_info: Any) -> list[Vulnerability]:
        """Detect overly permissive CORS configurations."""
        vulnerabilities: list[Vulnerability] = []

        for line_num, line in enumerate(file_info.lines, start=1):
            for pattern, description in self.CORS_PATTERNS:
                if pattern.search(line):
                    snippet = self._get_code_snippet(file_info.lines, line_num)

                    vulnerabilities.append(
                        self._create_vulnerability(
                            title=description,
                            description=(
                                f"{description}. Overly permissive CORS can allow "
                                "malicious websites to make requests on behalf of users."
                            ),
                            severity=Severity.MEDIUM,
                            file_path=file_info.path,
                            line_number=line_num,
                            column=0,
                            code_snippet=snippet,
                            recommendation=(
                                "Restrict CORS to specific trusted origins. "
                                "Avoid using wildcard (*) in production."
                            ),
                            cwe_id="CWE-942",
                            confidence=0.8,
                        )
                    )

        return vulnerabilities

    def _detect_binding_issues(self, file_info: Any) -> list[Vulnerability]:
        """Detect services binding to all network interfaces."""
        vulnerabilities: list[Vulnerability] = []

        for line_num, line in enumerate(file_info.lines, start=1):
            for pattern, description in self.BIND_PATTERNS:
                if pattern.search(line):
                    snippet = self._get_code_snippet(file_info.lines, line_num)

                    vulnerabilities.append(
                        self._create_vulnerability(
                            title=description,
                            description=(
                                f"{description}. Binding to 0.0.0.0 makes the service "
                                "accessible from any network interface, which may not "
                                "be intended in production."
                            ),
                            severity=Severity.LOW,
                            file_path=file_info.path,
                            line_number=line_num,
                            column=0,
                            code_snippet=snippet,
                            recommendation=(
                                "Bind to specific interfaces (e.g., 127.0.0.1 for local only) "
                                "or use environment variables to control the binding address."
                            ),
                            cwe_id="CWE-668",
                            confidence=0.7,
                        )
                    )

        return vulnerabilities

    def _detect_secret_key_issues(self, file_info: Any) -> list[Vulnerability]:
        """Detect hardcoded secret keys in configuration."""
        vulnerabilities: list[Vulnerability] = []

        for line_num, line in enumerate(file_info.lines, start=1):
            # Skip if using environment variable
            if "os.environ" in line or "os.getenv" in line or "config[" in line:
                continue

            for pattern, description in self.SECRET_KEY_PATTERNS:
                if pattern.search(line):
                    snippet = self._get_code_snippet(file_info.lines, line_num)

                    vulnerabilities.append(
                        self._create_vulnerability(
                            title=description,
                            description=(
                                f"{description}. Secret keys should be loaded from "
                                "environment variables or a secrets manager, not "
                                "hardcoded in source code."
                            ),
                            severity=Severity.HIGH,
                            file_path=file_info.path,
                            line_number=line_num,
                            column=0,
                            code_snippet=snippet,
                            recommendation=(
                                "Use environment variables: "
                                "SECRET_KEY = os.environ.get('SECRET_KEY')"
                            ),
                            cwe_id="CWE-798",
                            confidence=0.85,
                        )
                    )

        return vulnerabilities
