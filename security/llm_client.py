"""
LLM client supporting EPAM DIAL proxy and direct OpenAI API.

Priority: OPENAI_API_KEY takes over DIAL_TOKEN if both are set.
Identical interface to module-3.4-agents-mcp/agent/dial_client.py.
"""
from __future__ import annotations

import os

import httpx


class LLMClient:
    """
    Unified LLM client for chat completions.

    Detects provider from environment:
      OPENAI_API_KEY set  -> OpenAI API (api.openai.com)
      DIAL_TOKEN set      -> EPAM DIAL proxy (DIAL_BASE_URL required, VPN needed)
    """

    def __init__(self) -> None:
        openai_key = os.environ.get("OPENAI_API_KEY", "")
        dial_token = os.environ.get("DIAL_TOKEN", "")
        dial_base = os.environ.get("DIAL_BASE_URL", "https://ai-proxy.lab.epam.com")

        if openai_key:
            self.provider = "openai"
            self.chat_model = os.environ.get("OPENAI_CHAT_MODEL", "gpt-4.1-mini")
            self._base_url = "https://api.openai.com/v1"
            self._headers = {
                "Authorization": f"Bearer {openai_key}",
                "Content-Type": "application/json",
            }
        elif dial_token:
            self.provider = "dial"
            self.chat_model = os.environ.get("DIAL_CHAT_MODEL", "gpt-4o")
            self._base_url = dial_base.rstrip("/")
            self._headers = {
                "Api-Key": dial_token,
                "Content-Type": "application/json",
            }
        else:
            raise EnvironmentError(
                "Set OPENAI_API_KEY (OpenAI) or DIAL_TOKEN + DIAL_BASE_URL (EPAM DIAL)."
            )

    def chat(
        self,
        messages: list[dict],
        temperature: float = 0.3,
        max_tokens: int = 1024,
    ) -> str:
        """Send a chat completion request and return the assistant message text."""
        if self.provider == "openai":
            url = f"{self._base_url}/chat/completions"
            payload: dict = {
                "model": self.chat_model,
                "messages": messages,
                "temperature": temperature,
                "max_tokens": max_tokens,
            }
        else:
            url = f"{self._base_url}/openai/deployments/{self.chat_model}/chat/completions"
            payload = {
                "messages": messages,
                "temperature": temperature,
                "max_tokens": max_tokens,
            }
        resp = httpx.post(url, headers=self._headers, json=payload, timeout=60)
        resp.raise_for_status()
        return resp.json()["choices"][0]["message"]["content"]
