"""LLM integration for VulnHunter."""

from vulnhunter.llm.client import LLMClient
from vulnhunter.llm.prompts import SecurityPrompts

__all__ = ["LLMClient", "SecurityPrompts"]
