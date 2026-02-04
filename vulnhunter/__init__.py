"""VulnHunter - AI-powered vulnerability detection and patching framework."""

__version__ = "0.1.0"
__author__ = "VulnHunter Team"

from vulnhunter.core.scanner import Scanner
from vulnhunter.config import Config

__all__ = ["Scanner", "Config", "__version__"]
