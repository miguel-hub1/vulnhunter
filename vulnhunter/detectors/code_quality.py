"""Code quality and security detector for VulnHunter."""

from __future__ import annotations

import re
from typing import Any

from vulnhunter.config import Severity
from vulnhunter.detectors.base import BaseDetector, Vulnerability
from vulnhunter.utils.code_parser import CodeParser


class CodeQualityDetector(BaseDetector):
    """Detects code quality issues with security implications."""

    name = "code_quality"
    vuln_type = "code_quality"
    description = "Detects unsafe deserialization, path traversal, SSRF, and other code quality security issues"

    # Unsafe deserialization functions
    UNSAFE_DESERIALIZE = {
        "pickle.load": ("Pickle deserialization", "CWE-502"),
        "pickle.loads": ("Pickle deserialization", "CWE-502"),
        "cPickle.load": ("cPickle deserialization", "CWE-502"),
        "cPickle.loads": ("cPickle deserialization", "CWE-502"),
        "yaml.load": ("YAML deserialization", "CWE-502"),
        "yaml.unsafe_load": ("Unsafe YAML deserialization", "CWE-502"),
        "marshal.load": ("Marshal deserialization", "CWE-502"),
        "marshal.loads": ("Marshal deserialization", "CWE-502"),
        "shelve.open": ("Shelve deserialization", "CWE-502"),
    }

    # Path manipulation functions that may be vulnerable
    PATH_FUNCTIONS = {
        "open",
        "os.path.join",
        "pathlib.Path",
        "shutil.copy",
        "shutil.move",
        "os.remove",
        "os.unlink",
        "os.rename",
    }

    # HTTP request functions (potential SSRF)
    HTTP_FUNCTIONS = {
        "requests.get",
        "requests.post",
        "requests.put",
        "requests.delete",
        "requests.request",
        "urllib.request.urlopen",
        "urllib.urlopen",
        "httpx.get",
        "httpx.post",
        "aiohttp.ClientSession",
    }

    # Dangerous XML parsing
    XML_PATTERNS = [
        (re.compile(r'xml\.etree\.ElementTree\.parse'), "XML parsing", "CWE-611"),
        (re.compile(r'lxml\.etree\.parse'), "lxml parsing", "CWE-611"),
        (re.compile(r'xml\.dom\.minidom\.parse'), "XML DOM parsing", "CWE-611"),
        (re.compile(r'xml\.sax\.parse'), "XML SAX parsing", "CWE-611"),
    ]

    # Assert statements (can be disabled with -O)
    ASSERT_PATTERN = re.compile(r'^\s*assert\s+')

    # Random for security
    INSECURE_RANDOM = {
        "random.random",
        "random.randint",
        "random.choice",
        "random.randrange",
        "random.sample",
    }

    async def detect(self, file_info: Any) -> list[Vulnerability]:
        """Detect code quality issues in a file."""
        vulnerabilities: list[Vulnerability] = []

        parser = CodeParser(file_info.content, file_info.path)

        if not parser.is_valid:
            return vulnerabilities

        # Check unsafe deserialization
        vulnerabilities.extend(self._detect_unsafe_deserialization(parser, file_info))

        # Check path traversal
        vulnerabilities.extend(self._detect_path_traversal(parser, file_info))

        # Check SSRF
        vulnerabilities.extend(self._detect_ssrf(parser, file_info))

        # Check XML vulnerabilities
        vulnerabilities.extend(self._detect_xml_vulnerabilities(file_info))

        # Check assert statements
        vulnerabilities.extend(self._detect_assert_security(file_info))

        # Check insecure randomness
        vulnerabilities.extend(self._detect_insecure_random(parser, file_info))

        # Check exception handling
        vulnerabilities.extend(self._detect_exception_issues(parser, file_info))

        return vulnerabilities

    def _detect_unsafe_deserialization(
        self, parser: CodeParser, file_info: Any
    ) -> list[Vulnerability]:
        """Detect unsafe deserialization that could lead to RCE."""
        vulnerabilities: list[Vulnerability] = []

        for func_name, (description, cwe_id) in self.UNSAFE_DESERIALIZE.items():
            calls = parser.find_calls({func_name})

            for call in calls:
                # Check if yaml.load uses safe_loader
                if "yaml.load" in func_name:
                    if "Loader" in call.kwargs or "SafeLoader" in str(call.args):
                        continue

                snippet = self._get_code_snippet(file_info.lines, call.line_number)

                vulnerabilities.append(
                    self._create_vulnerability(
                        title=f"Unsafe deserialization: {description}",
                        description=(
                            f"{description} can execute arbitrary code when loading "
                            f"untrusted data. An attacker could craft malicious serialized "
                            f"data to achieve remote code execution."
                        ),
                        severity=Severity.HIGH,
                        file_path=file_info.path,
                        line_number=call.line_number,
                        column=call.column,
                        code_snippet=snippet,
                        recommendation=(
                            "Avoid deserializing untrusted data. "
                            "Use safer alternatives like JSON or yaml.safe_load(). "
                            "If pickle is required, implement signature verification."
                        ),
                        cwe_id=cwe_id,
                        confidence=0.85,
                        function=func_name,
                    )
                )

        return vulnerabilities

    def _detect_path_traversal(
        self, parser: CodeParser, file_info: Any
    ) -> list[Vulnerability]:
        """Detect potential path traversal vulnerabilities."""
        vulnerabilities: list[Vulnerability] = []

        calls = parser.find_calls(self.PATH_FUNCTIONS)

        for call in calls:
            if not call.args:
                continue

            first_arg = call.args[0]

            # Check if argument is a variable (potential user input)
            is_variable = not (
                first_arg.startswith('"')
                or first_arg.startswith("'")
                or first_arg.startswith("Path(")
            )

            # Check for string concatenation
            has_concat = "+" in first_arg or "f'" in first_arg or 'f"' in first_arg

            if is_variable or has_concat:
                # Check if there's path validation nearby
                context_lines = parser.get_lines(
                    max(1, call.line_number - 5),
                    call.line_number + 1
                )
                context = "\n".join(context_lines)

                # Skip if common validation patterns are present
                validation_patterns = [
                    "os.path.abspath",
                    "os.path.realpath",
                    "pathlib",
                    ".resolve()",
                    "secure_filename",
                ]
                if any(p in context for p in validation_patterns):
                    continue

                snippet = self._get_code_snippet(file_info.lines, call.line_number)

                vulnerabilities.append(
                    self._create_vulnerability(
                        title=f"Potential path traversal in {call.name}()",
                        description=(
                            f"File operation with potentially user-controlled path. "
                            f"Without proper validation, attackers could use '../' sequences "
                            f"to access files outside the intended directory."
                        ),
                        severity=Severity.MEDIUM,
                        file_path=file_info.path,
                        line_number=call.line_number,
                        column=call.column,
                        code_snippet=snippet,
                        recommendation=(
                            "Validate and sanitize file paths. Use os.path.realpath() "
                            "to resolve the full path, then verify it's within the "
                            "allowed directory. Consider using secure_filename() for uploads."
                        ),
                        cwe_id="CWE-22",
                        confidence=0.6,
                        function=call.full_name,
                    )
                )

        return vulnerabilities

    def _detect_ssrf(
        self, parser: CodeParser, file_info: Any
    ) -> list[Vulnerability]:
        """Detect potential Server-Side Request Forgery vulnerabilities."""
        vulnerabilities: list[Vulnerability] = []

        calls = parser.find_calls(self.HTTP_FUNCTIONS)

        for call in calls:
            if not call.args:
                continue

            url_arg = call.args[0]

            # Check if URL is a variable (potential user input)
            is_variable = not (
                url_arg.startswith('"')
                or url_arg.startswith("'")
            )

            # Check for string formatting
            has_format = any(p in url_arg for p in [".format", "f'", 'f"', "%"])

            if is_variable or has_format:
                snippet = self._get_code_snippet(file_info.lines, call.line_number)

                vulnerabilities.append(
                    self._create_vulnerability(
                        title="Potential SSRF vulnerability",
                        description=(
                            f"HTTP request to potentially user-controlled URL. "
                            f"An attacker could manipulate the URL to make requests "
                            f"to internal services or arbitrary external hosts."
                        ),
                        severity=Severity.MEDIUM,
                        file_path=file_info.path,
                        line_number=call.line_number,
                        column=call.column,
                        code_snippet=snippet,
                        recommendation=(
                            "Validate URLs against an allowlist of allowed hosts/schemes. "
                            "Block requests to internal IP ranges (127.0.0.0/8, 10.0.0.0/8, "
                            "172.16.0.0/12, 192.168.0.0/16). Use a dedicated HTTP client "
                            "with SSRF protections."
                        ),
                        cwe_id="CWE-918",
                        confidence=0.6,
                        function=call.full_name,
                    )
                )

        return vulnerabilities

    def _detect_xml_vulnerabilities(self, file_info: Any) -> list[Vulnerability]:
        """Detect XML parsing vulnerabilities (XXE)."""
        vulnerabilities: list[Vulnerability] = []

        for line_num, line in enumerate(file_info.lines, start=1):
            for pattern, description, cwe_id in self.XML_PATTERNS:
                if pattern.search(line):
                    # Check if defusedxml is being used
                    if "defusedxml" in file_info.content:
                        continue

                    snippet = self._get_code_snippet(file_info.lines, line_num)

                    vulnerabilities.append(
                        self._create_vulnerability(
                            title=f"Potential XXE vulnerability: {description}",
                            description=(
                                f"XML parsing without explicit XXE protection. "
                                f"Attackers could use XML External Entities to read "
                                f"local files, perform SSRF, or cause denial of service."
                            ),
                            severity=Severity.MEDIUM,
                            file_path=file_info.path,
                            line_number=line_num,
                            column=0,
                            code_snippet=snippet,
                            recommendation=(
                                "Use defusedxml library for safe XML parsing, or "
                                "explicitly disable external entity processing."
                            ),
                            cwe_id=cwe_id,
                            confidence=0.7,
                        )
                    )

        return vulnerabilities

    def _detect_assert_security(self, file_info: Any) -> list[Vulnerability]:
        """Detect assert statements used for security checks."""
        vulnerabilities: list[Vulnerability] = []

        for line_num, line in enumerate(file_info.lines, start=1):
            if self.ASSERT_PATTERN.match(line):
                # Check if it looks like a security check
                security_keywords = [
                    "auth", "permission", "admin", "user", "password",
                    "token", "access", "role", "valid", "check",
                ]
                line_lower = line.lower()
                is_security_check = any(kw in line_lower for kw in security_keywords)

                if is_security_check:
                    snippet = self._get_code_snippet(file_info.lines, line_num)

                    vulnerabilities.append(
                        self._create_vulnerability(
                            title="Assert used for security check",
                            description=(
                                "Assert statement appears to be used for security validation. "
                                "Assert statements are removed when Python runs with "
                                "optimization (-O flag), bypassing the security check."
                            ),
                            severity=Severity.MEDIUM,
                            file_path=file_info.path,
                            line_number=line_num,
                            column=0,
                            code_snippet=snippet,
                            recommendation=(
                                "Use explicit if statements with exceptions for security checks. "
                                "Example: if not condition: raise PermissionError('...')"
                            ),
                            cwe_id="CWE-617",
                            confidence=0.7,
                        )
                    )

        return vulnerabilities

    def _detect_insecure_random(
        self, parser: CodeParser, file_info: Any
    ) -> list[Vulnerability]:
        """Detect use of insecure random number generators for security."""
        vulnerabilities: list[Vulnerability] = []

        calls = parser.find_calls(self.INSECURE_RANDOM)

        for call in calls:
            # Check context for security-related usage
            context_lines = parser.get_lines(
                max(1, call.line_number - 3),
                min(len(file_info.lines), call.line_number + 3)
            )
            context = "\n".join(context_lines).lower()

            security_keywords = [
                "token", "key", "secret", "password", "salt",
                "nonce", "session", "auth", "csrf", "otp",
            ]

            is_security_context = any(kw in context for kw in security_keywords)

            if is_security_context:
                snippet = self._get_code_snippet(file_info.lines, call.line_number)

                vulnerabilities.append(
                    self._create_vulnerability(
                        title="Insecure random for security-sensitive operation",
                        description=(
                            f"The {call.full_name}() function is not cryptographically "
                            f"secure and should not be used for security purposes. "
                            f"An attacker could predict the generated values."
                        ),
                        severity=Severity.MEDIUM,
                        file_path=file_info.path,
                        line_number=call.line_number,
                        column=call.column,
                        code_snippet=snippet,
                        recommendation=(
                            "Use secrets module for security-sensitive randomness: "
                            "secrets.token_hex(), secrets.token_urlsafe(), or "
                            "secrets.token_bytes()"
                        ),
                        cwe_id="CWE-330",
                        confidence=0.7,
                        function=call.full_name,
                    )
                )

        return vulnerabilities

    def _detect_exception_issues(
        self, parser: CodeParser, file_info: Any
    ) -> list[Vulnerability]:
        """Detect bare except clauses that might hide security issues."""
        vulnerabilities: list[Vulnerability] = []

        # Pattern for bare except
        bare_except = re.compile(r'^\s*except\s*:')

        for line_num, line in enumerate(file_info.lines, start=1):
            if bare_except.match(line):
                snippet = self._get_code_snippet(file_info.lines, line_num)

                vulnerabilities.append(
                    self._create_vulnerability(
                        title="Bare except clause",
                        description=(
                            "Bare except clause catches all exceptions including "
                            "KeyboardInterrupt and SystemExit. This can hide security "
                            "issues and make debugging difficult."
                        ),
                        severity=Severity.LOW,
                        file_path=file_info.path,
                        line_number=line_num,
                        column=0,
                        code_snippet=snippet,
                        recommendation=(
                            "Catch specific exceptions: except ValueError: or "
                            "except Exception: if you need to catch all standard exceptions."
                        ),
                        cwe_id="CWE-396",
                        confidence=0.9,
                    )
                )

        return vulnerabilities
