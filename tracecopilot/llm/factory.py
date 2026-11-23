"""Factories creating configured ``LLMClient`` and ``SemanticClient`` instances."""

from __future__ import annotations

from pathlib import Path

from tracecopilot.config import ConfigError, LLMConfig
from tracecopilot.llm.client import LLMClient
from tracecopilot.llm.providers import GeminiLLMClient, OpenAILLMClient
from tracecopilot.llm.retrieval import OpenAISemanticClient, SemanticClient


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
        base_url=cfg.base_url,
        provider_name=cfg.provider,
        use_response_format=cfg.use_response_format,
        disable_thinking=cfg.disable_thinking,
        debug_dump=cfg.debug_dump,
        data_dir=data_dir,
    )


def create_semantic_client(cfg: LLMConfig) -> SemanticClient | None:
    """Instantiate an Embedding + Reranker client when configured on ``cfg``."""
    if cfg.provider == "none" or not cfg.embedding_model:
        return None
    api_key = cfg.require_api_key()
    return OpenAISemanticClient(
        api_key=api_key,
        embedding_model=cfg.embedding_model,
        reranker_model=cfg.reranker_model,
        base_url=cfg.base_url,
    )
