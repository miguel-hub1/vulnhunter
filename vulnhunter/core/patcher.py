"""Auto-patcher for generating security fixes."""

from __future__ import annotations

import difflib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional, Any

from vulnhunter.config import Config
from vulnhunter.detectors.base import Vulnerability
from vulnhunter.llm.client import LLMClient
from vulnhunter.utils.code_parser import validate_python_syntax


@dataclass
class Patch:
    """Represents a security patch for a vulnerability."""

    vulnerability: Vulnerability
    original_code: str
    patched_code: str
    explanation: str
    additional_imports: list[str] = field(default_factory=list)
    breaking_changes: Optional[str] = None
    is_valid: bool = True
    validation_error: Optional[str] = None

    @property
    def diff(self) -> str:
        """Generate unified diff between original and patched code."""
        original_lines = self.original_code.splitlines(keepends=True)
        patched_lines = self.patched_code.splitlines(keepends=True)

        diff_lines = difflib.unified_diff(
            original_lines,
            patched_lines,
            fromfile=f"a/{self.vulnerability.file_path}",
            tofile=f"b/{self.vulnerability.file_path}",
            lineterm="",
        )

        return "".join(diff_lines)

    @property
    def has_changes(self) -> bool:
        """Check if the patch actually makes changes."""
        return self.original_code.strip() != self.patched_code.strip()

    def to_dict(self) -> dict[str, Any]:
        """Convert to dictionary for JSON serialization."""
        return {
            "file_path": str(self.vulnerability.file_path),
            "line_number": self.vulnerability.line_number,
            "vulnerability_type": self.vulnerability.vuln_type,
            "original_code": self.original_code,
            "patched_code": self.patched_code,
            "explanation": self.explanation,
            "additional_imports": self.additional_imports,
            "breaking_changes": self.breaking_changes,
            "diff": self.diff,
            "is_valid": self.is_valid,
        }


class Patcher:
    """Generates security patches for vulnerabilities using LLM."""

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
        """Check if patch generation is available."""
        return self.llm_client.is_available()

    async def generate_patch(
        self,
        vulnerability: Vulnerability,
        full_file_content: Optional[str] = None,
        context_lines: int = 10,
    ) -> Optional[Patch]:
        """
        Generate a security patch for a vulnerability.

        Args:
            vulnerability: The vulnerability to patch
            full_file_content: Complete file content for context
            context_lines: Number of lines of context around the vulnerability

        Returns:
            Patch object or None if generation fails
        """
        # Get the code to patch
        if full_file_content:
            lines = full_file_content.splitlines()
            start = max(0, vulnerability.line_number - context_lines - 1)
            end = min(len(lines), vulnerability.line_number + context_lines)
            original_code = "\n".join(lines[start:end])
        else:
            original_code = vulnerability.code_snippet

        # Generate patch using LLM
        result = await self.llm_client.generate_patch(
            original_code=original_code,
            file_path=str(vulnerability.file_path),
            vulnerability_title=vulnerability.title,
            vulnerability_description=vulnerability.description,
            cwe_id=vulnerability.cwe_id,
        )

        if not result:
            return None

        patched_code = result.get("patched_code", "")
        explanation = result.get("explanation", "")
        additional_imports = result.get("additional_imports", [])
        breaking_changes = result.get("breaking_changes")

        # Validate the patched code
        is_valid, validation_error = self._validate_patch(patched_code)

        patch = Patch(
            vulnerability=vulnerability,
            original_code=original_code,
            patched_code=patched_code,
            explanation=explanation,
            additional_imports=additional_imports,
            breaking_changes=breaking_changes,
            is_valid=is_valid,
            validation_error=validation_error,
        )

        # Store patch in vulnerability
        vulnerability.suggested_fix = patched_code

        return patch

    async def generate_patches(
        self,
        vulnerabilities: list[Vulnerability],
        file_contents: Optional[dict[Path, str]] = None,
    ) -> list[Patch]:
        """
        Generate patches for multiple vulnerabilities.

        Args:
            vulnerabilities: List of vulnerabilities to patch
            file_contents: Optional dict mapping file paths to content

        Returns:
            List of generated patches
        """
        patches: list[Patch] = []

        for vuln in vulnerabilities:
            file_content = None
            if file_contents and vuln.file_path in file_contents:
                file_content = file_contents[vuln.file_path]

            patch = await self.generate_patch(
                vulnerability=vuln,
                full_file_content=file_content,
            )

            if patch:
                patches.append(patch)

        return patches

    def _validate_patch(self, code: str) -> tuple[bool, Optional[str]]:
        """
        Validate that patched code is syntactically correct.

        Returns:
            Tuple of (is_valid, error_message)
        """
        return validate_python_syntax(code)

    def apply_patch(
        self,
        patch: Patch,
        file_content: str,
    ) -> Optional[str]:
        """
        Apply a patch to file content.

        Note: This is a simple replacement and may not work for all cases.
        For production use, consider using a proper diff/patch library.

        Args:
            patch: The patch to apply
            file_content: Current file content

        Returns:
            Updated file content or None if application fails
        """
        if not patch.is_valid:
            return None

        if not patch.has_changes:
            return file_content

        # Simple replacement strategy
        # In practice, you'd want more sophisticated patching
        original_stripped = patch.original_code.strip()
        patched_stripped = patch.patched_code.strip()

        if original_stripped in file_content:
            return file_content.replace(original_stripped, patched_stripped, 1)

        # Try line-by-line matching for the key vulnerable line
        lines = file_content.splitlines()
        vuln_line_idx = patch.vulnerability.line_number - 1

        if 0 <= vuln_line_idx < len(lines):
            original_line = lines[vuln_line_idx]
            # Find the corresponding patched line
            patched_lines = patch.patched_code.splitlines()
            for patched_line in patched_lines:
                if patched_line.strip() and patched_line.strip() != original_line.strip():
                    lines[vuln_line_idx] = patched_line
                    return "\n".join(lines)

        return None

    def create_patch_file(
        self,
        patches: list[Patch],
        output_path: Path,
    ) -> None:
        """
        Create a unified diff patch file from multiple patches.

        Args:
            patches: List of patches to include
            output_path: Path to write the patch file
        """
        patch_content = []

        for patch in patches:
            if patch.has_changes and patch.is_valid:
                patch_content.append(f"# Patch for: {patch.vulnerability.title}")
                patch_content.append(f"# File: {patch.vulnerability.file_path}")
                patch_content.append(f"# {patch.explanation}")
                patch_content.append("")
                patch_content.append(patch.diff)
                patch_content.append("")

        output_path.write_text("\n".join(patch_content))
