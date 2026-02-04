"""Abstract LLM client for VulnHunter."""

from __future__ import annotations

import json
from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Optional, Any

from vulnhunter.config import Config, LLMProvider


@dataclass
class LLMResponse:
    """Response from an LLM."""

    content: str
    model: str
    usage: dict[str, int]
    raw_response: Optional[Any] = None

    def parse_json(self) -> Optional[dict[str, Any]]:
        """Attempt to parse the response as JSON."""
        try:
            # Try to extract JSON from markdown code blocks
            content = self.content.strip()
            if "```json" in content:
                start = content.find("```json") + 7
                end = content.find("```", start)
                content = content[start:end].strip()
            elif "```" in content:
                start = content.find("```") + 3
                end = content.find("```", start)
                content = content[start:end].strip()

            return json.loads(content)
        except json.JSONDecodeError:
            return None


class BaseLLMProvider(ABC):
    """Base class for LLM providers."""

    @abstractmethod
    async def complete(
        self,
        system_prompt: str,
        user_prompt: str,
        max_tokens: int = 4096,
        temperature: float = 0.1,
    ) -> LLMResponse:
        """Send a completion request to the LLM."""
        pass

    @abstractmethod
    def is_available(self) -> bool:
        """Check if the provider is available (API key set, etc.)."""
        pass


class OpenAIProvider(BaseLLMProvider):
    """OpenAI API provider."""

    def __init__(self, api_key: str, model: str = "gpt-4o"):
        self.api_key = api_key
        self.model = model
        self._client: Optional[Any] = None

    def _get_client(self) -> Any:
        """Lazily initialize the OpenAI client."""
        if self._client is None:
            try:
                from openai import AsyncOpenAI
                self._client = AsyncOpenAI(api_key=self.api_key)
            except ImportError:
                raise ImportError("openai package not installed. Run: pip install openai")
        return self._client

    def is_available(self) -> bool:
        return bool(self.api_key)

    async def complete(
        self,
        system_prompt: str,
        user_prompt: str,
        max_tokens: int = 4096,
        temperature: float = 0.1,
    ) -> LLMResponse:
        client = self._get_client()

        response = await client.chat.completions.create(
            model=self.model,
            messages=[
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
            max_tokens=max_tokens,
            temperature=temperature,
        )

        return LLMResponse(
            content=response.choices[0].message.content or "",
            model=response.model,
            usage={
                "prompt_tokens": response.usage.prompt_tokens if response.usage else 0,
                "completion_tokens": response.usage.completion_tokens if response.usage else 0,
                "total_tokens": response.usage.total_tokens if response.usage else 0,
            },
            raw_response=response,
        )


class AnthropicProvider(BaseLLMProvider):
    """Anthropic API provider."""

    def __init__(self, api_key: str, model: str = "claude-sonnet-4-20250514"):
        self.api_key = api_key
        self.model = model
        self._client: Optional[Any] = None

    def _get_client(self) -> Any:
        """Lazily initialize the Anthropic client."""
        if self._client is None:
            try:
                from anthropic import AsyncAnthropic
                self._client = AsyncAnthropic(api_key=self.api_key)
            except ImportError:
                raise ImportError("anthropic package not installed. Run: pip install anthropic")
        return self._client

    def is_available(self) -> bool:
        return bool(self.api_key)

    async def complete(
        self,
        system_prompt: str,
        user_prompt: str,
        max_tokens: int = 4096,
        temperature: float = 0.1,
    ) -> LLMResponse:
        client = self._get_client()

        response = await client.messages.create(
            model=self.model,
            max_tokens=max_tokens,
            system=system_prompt,
            messages=[
                {"role": "user", "content": user_prompt},
            ],
            temperature=temperature,
        )

        content = ""
        for block in response.content:
            if hasattr(block, "text"):
                content += block.text

        return LLMResponse(
            content=content,
            model=response.model,
            usage={
                "prompt_tokens": response.usage.input_tokens,
                "completion_tokens": response.usage.output_tokens,
                "total_tokens": response.usage.input_tokens + response.usage.output_tokens,
            },
            raw_response=response,
        )


class LLMClient:
    """Unified LLM client that supports multiple providers."""

    def __init__(self, config: Optional[Config] = None):
        self.config = config or Config.from_env()
        self._provider: Optional[BaseLLMProvider] = None

    def _init_provider(self) -> BaseLLMProvider:
        """Initialize the appropriate provider based on config."""
        if self.config.llm.provider == LLMProvider.OPENAI:
            if not self.config.llm.openai_api_key:
                raise ValueError("OpenAI API key not configured")
            return OpenAIProvider(
                api_key=self.config.llm.openai_api_key,
                model=self.config.llm.openai_model,
            )
        elif self.config.llm.provider == LLMProvider.ANTHROPIC:
            if not self.config.llm.anthropic_api_key:
                raise ValueError("Anthropic API key not configured")
            return AnthropicProvider(
                api_key=self.config.llm.anthropic_api_key,
                model=self.config.llm.anthropic_model,
            )
        else:
            raise ValueError(f"Unknown provider: {self.config.llm.provider}")

    @property
    def provider(self) -> BaseLLMProvider:
        """Get the LLM provider, initializing if needed."""
        if self._provider is None:
            self._provider = self._init_provider()
        return self._provider

    def is_available(self) -> bool:
        """Check if LLM is available."""
        try:
            return self.provider.is_available()
        except Exception:
            return False

    async def analyze_vulnerability(
        self,
        code: str,
        file_path: str,
        detection_type: str,
        line_number: int,
        function_context: str = "unknown",
    ) -> Optional[dict[str, Any]]:
        """
        Use LLM to analyze a potential vulnerability.

        Returns parsed JSON response or None if analysis fails.
        """
        from vulnhunter.llm.prompts import SecurityPrompts

        system_prompt, user_prompt = SecurityPrompts.get_vulnerability_analysis_prompt(
            code=code,
            file_path=file_path,
            detection_type=detection_type,
            line_number=line_number,
            function_context=function_context,
        )

        response = await self.provider.complete(
            system_prompt=system_prompt,
            user_prompt=user_prompt,
            max_tokens=self.config.llm.max_tokens,
            temperature=self.config.llm.temperature,
        )

        return response.parse_json()

    async def generate_patch(
        self,
        original_code: str,
        file_path: str,
        vulnerability_title: str,
        vulnerability_description: str,
        cwe_id: Optional[str] = None,
    ) -> Optional[dict[str, Any]]:
        """
        Use LLM to generate a security patch.

        Returns parsed JSON response or None if generation fails.
        """
        from vulnhunter.llm.prompts import SecurityPrompts

        system_prompt, user_prompt = SecurityPrompts.get_patch_generation_prompt(
            original_code=original_code,
            file_path=file_path,
            vulnerability_title=vulnerability_title,
            vulnerability_description=vulnerability_description,
            cwe_id=cwe_id,
        )

        response = await self.provider.complete(
            system_prompt=system_prompt,
            user_prompt=user_prompt,
            max_tokens=self.config.llm.max_tokens,
            temperature=self.config.llm.temperature,
        )

        return response.parse_json()

    async def assess_severity(
        self,
        vuln_type: str,
        description: str,
        code_context: str,
        function_name: str = "unknown",
    ) -> Optional[dict[str, Any]]:
        """
        Use LLM to assess vulnerability severity.

        Returns parsed JSON response or None if assessment fails.
        """
        from vulnhunter.llm.prompts import SecurityPrompts

        system_prompt, user_prompt = SecurityPrompts.get_severity_assessment_prompt(
            vuln_type=vuln_type,
            description=description,
            code_context=code_context,
            function_name=function_name,
        )

        response = await self.provider.complete(
            system_prompt=system_prompt,
            user_prompt=user_prompt,
            max_tokens=self.config.llm.max_tokens,
            temperature=self.config.llm.temperature,
        )

        return response.parse_json()
