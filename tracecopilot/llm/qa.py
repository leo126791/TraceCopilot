"""Structured grounded Case Q&A helper inside ``tracecopilot.llm``.

Receives pre-computed deterministic Python statistics alongside sanitized normalized
transactions so the LLM never performs arithmetic on its own (see SKILL.md §4-C-13).
"""

from __future__ import annotations

import json
import re
from collections.abc import Mapping

from pydantic import BaseModel, ConfigDict, Field

from tracecopilot.domain import CaseBundle, EvidenceRef, Finding
from tracecopilot.llm.client import LLMClient, LLMResult
from tracecopilot.llm.prompts import load_prompt
from tracecopilot.llm.sanitize import build_explanation_input

_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]+")
MAX_QUESTION_CHARS = 300


class CaseQAAnswer(BaseModel):
    """Structured single-turn answer returned by ``LLMClient.generate_structured``."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    answer_zh: str = Field(min_length=1)
    evidence: list[EvidenceRef] = Field(default_factory=list)


def sanitize_question_text(raw: str) -> str:
    """Strip control characters and bound user question length."""
    cleaned = _CONTROL_RE.sub(" ", raw).strip()
    return cleaned[:MAX_QUESTION_CHARS]


def answer_case_question_with_llm(
    client: LLMClient,
    bundle: CaseBundle,
    findings: list[Finding],
    *,
    question: str,
    precomputed_stats: Mapping[str, object],
    max_input_items: int = 25,
    max_output_tokens: int = 1200,
    timeout_s: float = 45.0,
    prompt_version: str = "v1",
) -> LLMResult[CaseQAAnswer]:
    """Generate a structured ``CaseQAAnswer`` anchored to ``precomputed_stats`` and case data."""
    clean_q = sanitize_question_text(question)
    if not clean_q:
        msg = "Question must not be empty."
        raise ValueError(msg)

    system_prompt, resolved_version = load_prompt("qa", prompt_version)
    base_data_text, _truncated, _included = build_explanation_input(
        bundle,
        findings,
        max_input_items=max_input_items,
    )
    stats_json = json.dumps(dict(precomputed_stats), ensure_ascii=False, separators=(",", ":"))
    user_prompt = (
        f"{base_data_text}\n"
        "以下為確定性程式預先計算完成之精確統計摘要（`precomputed_stats`）：\n"
        f"<BEGIN_PRECOMPUTED_STATS>\n{stats_json}\n<END_PRECOMPUTED_STATS>\n"
        "請針對下列複核問題產出繁體中文 JSON 回覆（`answer_zh` 與 `evidence`）：\n"
        f"<BEGIN_USER_QUESTION>\n{clean_q}\n<END_USER_QUESTION>\n"
    )
    return client.generate_structured(
        system=system_prompt,
        user=user_prompt,
        schema=CaseQAAnswer,
        prompt_version=resolved_version,
        timeout_s=timeout_s,
        max_output_tokens=max_output_tokens,
    )
