"""Security analysis prompts for LLM integration."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Optional


@dataclass
class PromptTemplate:
    """A prompt template with placeholders."""

    system: str
    user: str

    def format(self, **kwargs: str) -> tuple[str, str]:
        """Format the template with provided values."""
        return (
            self.system.format(**kwargs) if kwargs else self.system,
            self.user.format(**kwargs) if kwargs else self.user,
        )


class SecurityPrompts:
    """Collection of security analysis prompts."""

    VULNERABILITY_ANALYSIS = PromptTemplate(
        system="""You are a senior security engineer specializing in code review and vulnerability analysis.
Your task is to analyze code for security vulnerabilities with high precision.

When analyzing code:
1. Identify the specific vulnerability type
2. Explain the attack vector and potential impact
3. Assess the severity (critical, high, medium, low)
4. Provide a confidence score (0.0-1.0)
5. Suggest a specific fix

Be conservative - only flag issues you're confident are real vulnerabilities.
Consider the context and whether user input could actually reach the vulnerable code.""",
        user="""Analyze this code for security vulnerabilities:

File: {file_path}
Function context: {function_context}

Code:
```python
{code}
```

Initial detection: {detection_type}
Line number: {line_number}

Provide your analysis in this JSON format:
{{
    "is_vulnerable": true/false,
    "confidence": 0.0-1.0,
    "severity": "critical/high/medium/low/info",
    "vulnerability_type": "type name",
    "title": "brief title",
    "description": "detailed description of the vulnerability",
    "attack_scenario": "how an attacker could exploit this",
    "recommendation": "specific fix recommendation",
    "cwe_id": "CWE-XXX if applicable"
}}""",
    )

    PATCH_GENERATION = PromptTemplate(
        system="""You are a senior security engineer who writes secure, production-quality code.
Your task is to generate patches that fix security vulnerabilities while:
1. Maintaining the original functionality
2. Following the project's coding style
3. Adding appropriate input validation
4. Using secure defaults

Generate minimal, focused patches that only change what's necessary to fix the vulnerability.""",
        user="""Generate a security patch for this vulnerability:

File: {file_path}
Vulnerability: {vulnerability_title}
Description: {vulnerability_description}
CWE: {cwe_id}

Original code:
```python
{original_code}
```

Provide your patch in this JSON format:
{{
    "patched_code": "the fixed code",
    "explanation": "what the patch changes and why",
    "additional_imports": ["any new imports needed"],
    "breaking_changes": "any potential breaking changes to note"
}}""",
    )

    SEVERITY_ASSESSMENT = PromptTemplate(
        system="""You are a security analyst assessing vulnerability severity.
Use CVSS-like criteria to assess impact:
- Critical: Remote code execution, full system compromise
- High: Data breach, privilege escalation, authentication bypass
- Medium: Limited data exposure, denial of service
- Low: Information disclosure, minor security impact
- Info: Best practice violations, potential future issues

Consider exploitability, impact, and required conditions.""",
        user="""Assess the severity of this vulnerability:

Type: {vuln_type}
Description: {description}
Code context: {code_context}
Function: {function_name}

Can user input reach this code? {user_input_reachable}

Provide severity assessment as JSON:
{{
    "severity": "critical/high/medium/low/info",
    "cvss_estimate": 0.0-10.0,
    "exploitability": "easy/moderate/difficult",
    "impact": "description of potential impact",
    "prerequisites": ["conditions needed for exploitation"],
    "rationale": "explanation of severity rating"
}}""",
    )

    CODE_CONTEXT_ANALYSIS = PromptTemplate(
        system="""You are analyzing code to understand data flow and identify if user input can reach specific code locations.

Trace the data flow from entry points (HTTP handlers, CLI arguments, file reads, etc.) to the target code.
Identify if the data is validated, sanitized, or transformed along the way.""",
        user="""Analyze if user input can reach this code:

Target code at line {line_number}:
```python
{target_code}
```

Surrounding context:
```python
{context}
```

Imports in this file:
{imports}

Is this likely a:
1. Web application endpoint
2. CLI tool
3. Library code
4. Internal utility

Provide analysis as JSON:
{{
    "user_input_reachable": true/false,
    "confidence": 0.0-1.0,
    "data_sources": ["identified input sources"],
    "transformations": ["any validation/sanitization found"],
    "entry_points": ["identified entry points"],
    "rationale": "explanation"
}}""",
    )

    @classmethod
    def get_vulnerability_analysis_prompt(
        cls,
        code: str,
        file_path: str,
        detection_type: str,
        line_number: int,
        function_context: str = "unknown",
    ) -> tuple[str, str]:
        """Get formatted vulnerability analysis prompt."""
        return cls.VULNERABILITY_ANALYSIS.format(
            code=code,
            file_path=file_path,
            detection_type=detection_type,
            line_number=line_number,
            function_context=function_context,
        )

    @classmethod
    def get_patch_generation_prompt(
        cls,
        original_code: str,
        file_path: str,
        vulnerability_title: str,
        vulnerability_description: str,
        cwe_id: Optional[str] = None,
    ) -> tuple[str, str]:
        """Get formatted patch generation prompt."""
        return cls.PATCH_GENERATION.format(
            original_code=original_code,
            file_path=file_path,
            vulnerability_title=vulnerability_title,
            vulnerability_description=vulnerability_description,
            cwe_id=cwe_id or "N/A",
        )

    @classmethod
    def get_severity_assessment_prompt(
        cls,
        vuln_type: str,
        description: str,
        code_context: str,
        function_name: str = "unknown",
        user_input_reachable: str = "unknown",
    ) -> tuple[str, str]:
        """Get formatted severity assessment prompt."""
        return cls.SEVERITY_ASSESSMENT.format(
            vuln_type=vuln_type,
            description=description,
            code_context=code_context,
            function_name=function_name,
            user_input_reachable=user_input_reachable,
        )
