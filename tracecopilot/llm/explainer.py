"""High-level case explanation helper combining prompt loading, sanitization, and LLMClient."""

from __future__ import annotations

from tracecopilot.domain import CaseBundle, Finding, LLMExplanation
from tracecopilot.llm.client import LLMClient, LLMResult
from tracecopilot.llm.prompts import load_prompt
from tracecopilot.llm.sanitize import build_explanation_input


def explain_case(
    client: LLMClient,
    bundle: CaseBundle,
    findings: list[Finding],
    *,
    max_input_items: int = 50,
    max_output_tokens: int = 2000,
    timeout_s: float = 60.0,
    prompt_version: str = "v1",
) -> tuple[LLMResult[LLMExplanation], bool]:
    """Generate a structured ``LLMExplanation`` from sanitized normalized case data.

    Returns ``(result, truncated)`` where ``truncated`` indicates whether
    ``bundle.transactions`` exceeded ``max_input_items``.
    """
    system_prompt, resolved_version = load_prompt("explain", prompt_version)
    user_prompt, truncated, _included = build_explanation_input(
        bundle,
        findings,
        max_input_items=max_input_items,
    )
    result = client.generate_structured(
        system=system_prompt,
        user=user_prompt,
        schema=LLMExplanation,
        prompt_version=resolved_version,
        timeout_s=timeout_s,
        max_output_tokens=max_output_tokens,
    )
    return result, truncated
