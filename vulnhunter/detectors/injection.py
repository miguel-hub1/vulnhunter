"""SQL and Command Injection detector for VulnHunter."""

from __future__ import annotations

import re
from typing import Any

from vulnhunter.config import Severity
from vulnhunter.detectors.base import BaseDetector, Vulnerability
from vulnhunter.utils.code_parser import CodeParser


class InjectionDetector(BaseDetector):
    """Detects SQL injection and command injection vulnerabilities."""

    name = "injection"
    vuln_type = "injection"
    description = "Detects SQL injection, command injection, and other injection vulnerabilities"

    # Dangerous functions that may lead to command injection
    DANGEROUS_COMMAND_FUNCTIONS = {
        "os.system",
        "os.popen",
        "subprocess.call",
        "subprocess.run",
        "subprocess.Popen",
        "commands.getoutput",
        "commands.getstatusoutput",
        "eval",
        "exec",
        "execfile",
        "__import__",
    }

    # SQL execution patterns
    SQL_EXECUTE_PATTERNS = {
        "execute",
        "executemany",
        "executescript",
        "raw",
        "rawquery",
    }

    # Patterns that suggest string formatting with user input
    STRING_FORMAT_PATTERNS = [
        r'%\s*[({]',  # % formatting with variable
        r'\.format\s*\(',  # .format()
        r'f["\'].*\{',  # f-strings with variables
    ]

    # SQL keywords that suggest a query
    SQL_KEYWORDS = [
        "SELECT", "INSERT", "UPDATE", "DELETE", "DROP", "CREATE",
        "ALTER", "TRUNCATE", "UNION", "WHERE", "FROM", "INTO",
    ]

    async def detect(self, file_info: Any) -> list[Vulnerability]:
        """Detect injection vulnerabilities in a file."""
        vulnerabilities: list[Vulnerability] = []

        parser = CodeParser(file_info.content, file_info.path)

        if not parser.is_valid:
            return vulnerabilities

        # Check for command injection
        vulnerabilities.extend(self._detect_command_injection(parser, file_info))

        # Check for SQL injection
        vulnerabilities.extend(self._detect_sql_injection(parser, file_info))

        # Check for eval/exec with user input
        vulnerabilities.extend(self._detect_code_injection(parser, file_info))

        return vulnerabilities

    def _detect_command_injection(
        self, parser: CodeParser, file_info: Any
    ) -> list[Vulnerability]:
        """Detect potential command injection vulnerabilities."""
        vulnerabilities: list[Vulnerability] = []

        # Find dangerous function calls
        dangerous_calls = parser.find_calls(self.DANGEROUS_COMMAND_FUNCTIONS)

        for call in dangerous_calls:
            # Skip if using shell=False explicitly for subprocess
            if call.full_name.startswith("subprocess."):
                shell_value = call.kwargs.get("shell", "")
                if shell_value == "False":
                    continue

            # Check if arguments contain variables (potential user input)
            has_variable_args = any(
                not (arg.startswith('"') or arg.startswith("'") or arg.isdigit())
                for arg in call.args
            )

            if has_variable_args or call.name in ("eval", "exec"):
                severity = Severity.HIGH if call.name in ("eval", "exec") else Severity.MEDIUM
                cwe_id = "CWE-78" if call.name not in ("eval", "exec") else "CWE-94"

                snippet = self._get_code_snippet(
                    file_info.lines, call.line_number
                )

                vulnerabilities.append(
                    self._create_vulnerability(
                        title=f"Potential command injection via {call.full_name}",
                        description=(
                            f"The function '{call.full_name}' is called with potentially "
                            f"untrusted input. If this input comes from user-controlled "
                            f"sources, it could allow an attacker to execute arbitrary commands."
                        ),
                        severity=severity,
                        file_path=file_info.path,
                        line_number=call.line_number,
                        column=call.column,
                        code_snippet=snippet,
                        recommendation=(
                            f"Avoid using {call.full_name} with user input. "
                            "Use subprocess with shell=False and pass arguments as a list. "
                            "Validate and sanitize all input before use."
                        ),
                        cwe_id=cwe_id,
                        confidence=0.7,
                        function_called=call.full_name,
                        args=call.args,
                    )
                )

        return vulnerabilities

    def _detect_sql_injection(
        self, parser: CodeParser, file_info: Any
    ) -> list[Vulnerability]:
        """Detect potential SQL injection vulnerabilities."""
        vulnerabilities: list[Vulnerability] = []

        # Find SQL execution calls
        sql_calls = parser.find_calls(self.SQL_EXECUTE_PATTERNS)

        for call in sql_calls:
            # Check if the first argument looks like string concatenation/formatting
            if not call.args:
                continue

            first_arg = call.args[0]

            # Check for string formatting patterns
            is_formatted = any(
                re.search(pattern, first_arg) for pattern in self.STRING_FORMAT_PATTERNS
            )

            # Check for string concatenation
            is_concatenated = "+" in first_arg and not first_arg.startswith('"')

            # Check if it contains SQL keywords
            has_sql = any(
                kw.lower() in first_arg.lower() for kw in self.SQL_KEYWORDS
            )

            if (is_formatted or is_concatenated) and has_sql:
                snippet = self._get_code_snippet(
                    file_info.lines, call.line_number
                )

                vulnerabilities.append(
                    self._create_vulnerability(
                        title="Potential SQL injection vulnerability",
                        description=(
                            "SQL query appears to be constructed using string formatting "
                            "or concatenation. This can lead to SQL injection if user input "
                            "is included without proper parameterization."
                        ),
                        severity=Severity.HIGH,
                        file_path=file_info.path,
                        line_number=call.line_number,
                        column=call.column,
                        code_snippet=snippet,
                        recommendation=(
                            "Use parameterized queries instead of string formatting. "
                            "Example: cursor.execute('SELECT * FROM users WHERE id = ?', (user_id,))"
                        ),
                        cwe_id="CWE-89",
                        confidence=0.8,
                        query_pattern=first_arg[:100],
                    )
                )

        # Also check for raw SQL patterns in strings
        for line_num, col, string_val in parser.find_string_literals():
            if len(string_val) < 10:
                continue

            # Check if it's a SQL query with formatting
            has_sql = any(kw.lower() in string_val.lower() for kw in self.SQL_KEYWORDS[:6])
            has_format = re.search(r'%s|%\(|\{[\w_]+\}', string_val) is not None

            if has_sql and has_format:
                line_content = parser.get_line(line_num)
                # Avoid duplicates with execute checks
                if ".execute" in line_content:
                    continue

                snippet = self._get_code_snippet(file_info.lines, line_num)

                vulnerabilities.append(
                    self._create_vulnerability(
                        title="SQL query with format placeholders",
                        description=(
                            "A SQL query string contains format placeholders. "
                            "Ensure parameterized queries are used instead of string formatting."
                        ),
                        severity=Severity.MEDIUM,
                        file_path=file_info.path,
                        line_number=line_num,
                        column=col,
                        code_snippet=snippet,
                        recommendation="Use parameterized queries with placeholders.",
                        cwe_id="CWE-89",
                        confidence=0.6,
                    )
                )

        return vulnerabilities

    def _detect_code_injection(
        self, parser: CodeParser, file_info: Any
    ) -> list[Vulnerability]:
        """Detect potential code injection via eval/exec."""
        vulnerabilities: list[Vulnerability] = []

        code_exec_calls = parser.find_calls({"eval", "exec", "compile"})

        for call in code_exec_calls:
            if not call.args:
                continue

            first_arg = call.args[0]

            # Skip if it's a simple string literal
            if first_arg.startswith('"') or first_arg.startswith("'"):
                # But warn if it contains format patterns
                if not any(
                    re.search(p, first_arg) for p in self.STRING_FORMAT_PATTERNS
                ):
                    continue

            snippet = self._get_code_snippet(file_info.lines, call.line_number)

            vulnerabilities.append(
                self._create_vulnerability(
                    title=f"Potential code injection via {call.name}()",
                    description=(
                        f"The {call.name}() function is called with a non-literal argument. "
                        f"If this includes user input, it could allow arbitrary code execution."
                    ),
                    severity=Severity.CRITICAL,
                    file_path=file_info.path,
                    line_number=call.line_number,
                    column=call.column,
                    code_snippet=snippet,
                    recommendation=(
                        f"Avoid using {call.name}() with user-controlled input. "
                        "Consider using ast.literal_eval() for safe evaluation of literals, "
                        "or implement a proper parser for your specific use case."
                    ),
                    cwe_id="CWE-94",
                    confidence=0.9 if call.name in ("eval", "exec") else 0.7,
                )
            )

        return vulnerabilities
