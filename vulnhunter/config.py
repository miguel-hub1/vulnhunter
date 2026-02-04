"""Configuration management for VulnHunter."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Optional

from dotenv import load_dotenv


class LLMProvider(str, Enum):
    """Supported LLM providers."""

    OPENAI = "openai"
    ANTHROPIC = "anthropic"


class OutputFormat(str, Enum):
    """Supported output formats."""

    JSON = "json"
    MARKDOWN = "markdown"
    HTML = "html"


class Severity(str, Enum):
    """Vulnerability severity levels."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


@dataclass
class LLMConfig:
    """LLM provider configuration."""

    provider: LLMProvider = LLMProvider.OPENAI
    openai_api_key: Optional[str] = None
    anthropic_api_key: Optional[str] = None
    openai_model: str = "gpt-4o"
    anthropic_model: str = "claude-sonnet-4-20250514"
    max_tokens: int = 4096
    temperature: float = 0.1


@dataclass
class ScanConfig:
    """Scanning configuration."""

    max_file_size: int = 1_048_576  # 1MB
    exclude_dirs: list[str] = field(
        default_factory=lambda: [
            ".git",
            ".venv",
            "venv",
            "node_modules",
            "__pycache__",
            ".pytest_cache",
            ".mypy_cache",
            ".ruff_cache",
            "dist",
            "build",
            "*.egg-info",
        ]
    )
    include_extensions: list[str] = field(default_factory=lambda: [".py"])
    vuln_types: Optional[list[str]] = None  # None means all types


@dataclass
class OutputConfig:
    """Output configuration."""

    format: OutputFormat = OutputFormat.MARKDOWN
    output_file: Optional[Path] = None
    verbose: bool = False
    show_code_context: bool = True
    context_lines: int = 5


@dataclass
class Config:
    """Main configuration class."""

    llm: LLMConfig = field(default_factory=LLMConfig)
    scan: ScanConfig = field(default_factory=ScanConfig)
    output: OutputConfig = field(default_factory=OutputConfig)

    @classmethod
    def from_env(cls, env_file: Optional[Path] = None) -> Config:
        """Load configuration from environment variables."""
        if env_file and env_file.exists():
            load_dotenv(env_file)
        else:
            load_dotenv()

        llm_config = LLMConfig(
            provider=LLMProvider(os.getenv("VULNHUNTER_LLM_PROVIDER", "openai")),
            openai_api_key=os.getenv("OPENAI_API_KEY"),
            anthropic_api_key=os.getenv("ANTHROPIC_API_KEY"),
            openai_model=os.getenv("VULNHUNTER_OPENAI_MODEL", "gpt-4o"),
            anthropic_model=os.getenv("VULNHUNTER_ANTHROPIC_MODEL", "claude-sonnet-4-20250514"),
        )

        exclude_dirs_str = os.getenv("VULNHUNTER_EXCLUDE_DIRS", "")
        exclude_dirs = (
            exclude_dirs_str.split(",")
            if exclude_dirs_str
            else ScanConfig().exclude_dirs
        )

        scan_config = ScanConfig(
            max_file_size=int(os.getenv("VULNHUNTER_MAX_FILE_SIZE", "1048576")),
            exclude_dirs=exclude_dirs,
        )

        output_config = OutputConfig(
            format=OutputFormat(os.getenv("VULNHUNTER_OUTPUT_FORMAT", "markdown")),
            verbose=os.getenv("VULNHUNTER_VERBOSE", "false").lower() == "true",
        )

        return cls(llm=llm_config, scan=scan_config, output=output_config)

    def validate(self) -> list[str]:
        """Validate configuration and return list of errors."""
        errors = []

        if self.llm.provider == LLMProvider.OPENAI and not self.llm.openai_api_key:
            errors.append("OpenAI API key not set. Set OPENAI_API_KEY environment variable.")

        if self.llm.provider == LLMProvider.ANTHROPIC and not self.llm.anthropic_api_key:
            errors.append("Anthropic API key not set. Set ANTHROPIC_API_KEY environment variable.")

        if self.scan.max_file_size <= 0:
            errors.append("max_file_size must be positive.")

        return errors
