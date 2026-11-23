"""LLM adapter interface, providers, versioned prompts, and input sanitization."""

from tracecopilot.llm.client import (
    LLMClient,
    LLMOutputInvalid,
    LLMResult,
    LLMUnavailable,
    Usage,
)
from tracecopilot.llm.explainer import explain_case
from tracecopilot.llm.factory import create_llm_client
from tracecopilot.llm.prompts import load_prompt
from tracecopilot.llm.providers import (
    FakeLLMCall,
    FakeLLMClient,
    GeminiLLMClient,
    OpenAILLMClient,
)
from tracecopilot.llm.sanitize import (
    INVALID_ASSET_PLACEHOLDER,
    build_explanation_input,
    sanitize_token_text,
)

__all__ = [
    "INVALID_ASSET_PLACEHOLDER",
    "FakeLLMCall",
    "FakeLLMClient",
    "GeminiLLMClient",
    "LLMClient",
    "LLMOutputInvalid",
    "LLMResult",
    "LLMUnavailable",
    "OpenAILLMClient",
    "Usage",
    "build_explanation_input",
    "create_llm_client",
    "explain_case",
    "load_prompt",
    "sanitize_token_text",
]
