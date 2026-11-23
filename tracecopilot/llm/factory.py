"""Factory creating the configured ``LLMClient`` (or ``None`` when disabled)."""

from __future__ import annotations

from pathlib import Path

from tracecopilot.config import ConfigError, LLMConfig
from tracecopilot.llm.client import LLMClient
from tracecopilot.llm.providers import GeminiLLMClient, OpenAILLMClient


def create_llm_client(cfg: LLMConfig, *, data_dir: Path = Path("data")) -> LLMClient | None:
    """Instantiate the provider adapter for ``cfg``, or return ``None`` if ``provider == 'none'``."""
    if cfg.provider == "none":
        return None
    if cfg.model is None or not cfg.model.strip():
        msg = f"Verified model ID is required for provider {cfg.provider!r}."
        raise ConfigError(msg)
    api_key = cfg.require_api_key()
    if cfg.provider == "gemini":
        return GeminiLLMClient(
            model=cfg.model,
            api_key=api_key,
            debug_dump=cfg.debug_dump,
            data_dir=data_dir,
        )
    return OpenAILLMClient(
        model=cfg.model,
        api_key=api_key,
        debug_dump=cfg.debug_dump,
        data_dir=data_dir,
    )
