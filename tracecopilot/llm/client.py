"""LLM client protocol, result types, and domain-neutral LLM exceptions."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol

from pydantic import BaseModel


@dataclass(frozen=True)
class Usage:
    """Token usage reported by an LLM provider."""

    input_tokens: int | None
    output_tokens: int | None


@dataclass(frozen=True)
class LLMResult[T: BaseModel]:
    """Structured, schema-validated result from an LLM call."""

    parsed: T
    provider: str
    model: str
    prompt_version: str
    usage: Usage
    latency_s: float


class LLMUnavailable(Exception):
    """Raised when the LLM provider is unreachable, rate-limited, or rejects auth."""


class LLMOutputInvalid(Exception):
    """Raised when LLM output fails strict JSON/schema validation after repair retry."""


class LLMClient(Protocol):
    """Single adapter boundary implemented by all LLM providers."""

    def generate_structured[T: BaseModel](
        self,
        *,
        system: str,
        user: str,
        schema: type[T],
        prompt_version: str,
        timeout_s: float,
        max_output_tokens: int,
    ) -> LLMResult[T]: ...
