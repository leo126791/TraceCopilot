"""Shared structured execution loop: tenacity retries, strict parsing, single repair retry."""

from __future__ import annotations

import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from pydantic import BaseModel, ValidationError
from tenacity import Retrying, retry_if_exception, stop_after_attempt, wait_exponential, wait_none

from tracecopilot.llm.client import LLMOutputInvalid, LLMResult, LLMUnavailable, Usage
from tracecopilot.llm.logging_utils import log_llm_call, maybe_dump_debug

_TRANSIENT_CLASS_MARKERS = ("Timeout", "RateLimit", "ServerError", "APIConnectionError")
_MAX_TRANSPORT_ATTEMPTS = 3
_MAX_SCHEMA_ATTEMPTS = 2


@dataclass(frozen=True)
class RawLLMResponse:
    """Unparsed text and token usage returned by a provider transport call."""

    text: str | None
    usage: Usage


def is_transient_error(exc: BaseException) -> bool:
    """Return True for retryable transport failures (timeout, 429, 5xx, connection)."""
    if isinstance(exc, (TimeoutError, ConnectionError)):
        return True
    status = getattr(exc, "status_code", None)
    if not isinstance(status, int):
        status = getattr(exc, "code", None)
    if isinstance(status, int) and (status == 429 or 500 <= status < 600):
        return True
    cls_name = type(exc).__name__
    return any(marker in cls_name for marker in _TRANSIENT_CLASS_MARKERS)


def _summarize_validation_error(exc: ValidationError) -> str:
    lines: list[str] = []
    for err in exc.errors(include_url=False, include_input=False)[:8]:
        loc = ".".join(str(part) for part in err.get("loc", ())) or "<root>"
        err_type = err.get("type", "validation_error")
        msg = err.get("msg", "invalid value")
        lines.append(f"- {loc} ({err_type}): {msg}")
    return "\n".join(lines) or "- invalid JSON payload"


def run_structured_call[T: BaseModel](
    *,
    provider: str,
    model: str,
    system: str,
    user: str,
    schema: type[T],
    prompt_version: str,
    timeout_s: float,
    max_output_tokens: int,
    invoke_raw: Callable[[str, str, type[T], float, int], RawLLMResponse],
    retry_wait_s: float = 0.5,
    debug_dump: bool = False,
    data_dir: Path = Path("data"),
) -> LLMResult[T]:
    """Execute one structured LLM request with tenacity backoff and at most one repair retry."""
    wait_strategy = (
        wait_none()
        if retry_wait_s <= 0
        else wait_exponential(multiplier=retry_wait_s, min=retry_wait_s, max=retry_wait_s * 8)
    )
    retrying = Retrying(
        stop=stop_after_attempt(_MAX_TRANSPORT_ATTEMPTS),
        retry=retry_if_exception(is_transient_error),
        wait=wait_strategy,
        reraise=True,
    )

    current_user = user
    start = time.perf_counter()

    for attempt in range(_MAX_SCHEMA_ATTEMPTS):
        try:
            raw: RawLLMResponse = retrying(
                invoke_raw,
                system,
                current_user,
                schema,
                timeout_s,
                max_output_tokens,
            )
        except Exception as exc:
            latency_s = time.perf_counter() - start
            log_llm_call(
                provider=provider,
                model=model,
                prompt_version=prompt_version,
                usage=Usage(input_tokens=None, output_tokens=None),
                latency_s=latency_s,
                system_text=system,
                user_text=current_user,
                response_text=None,
                outcome="unavailable",
            )
            msg = f"LLM provider {provider!r} unavailable ({type(exc).__name__})."
            raise LLMUnavailable(msg) from exc

        raw_text = raw.text
        validation_summary: str | None = None
        if raw_text is None or not raw_text.strip():
            validation_summary = "- <root> (empty_response): response text is empty"
        else:
            try:
                parsed = schema.model_validate_json(raw_text)
            except ValidationError as exc:
                validation_summary = _summarize_validation_error(exc)
            else:
                latency_s = time.perf_counter() - start
                log_llm_call(
                    provider=provider,
                    model=model,
                    prompt_version=prompt_version,
                    usage=raw.usage,
                    latency_s=latency_s,
                    system_text=system,
                    user_text=current_user,
                    response_text=raw_text,
                    outcome="ok",
                )
                maybe_dump_debug(
                    enabled=debug_dump,
                    data_dir=data_dir,
                    provider=provider,
                    model=model,
                    prompt_version=prompt_version,
                    system_text=system,
                    user_text=current_user,
                    response_text=raw_text,
                    outcome="ok",
                )
                return LLMResult(
                    parsed=parsed,
                    provider=provider,
                    model=model,
                    prompt_version=prompt_version,
                    usage=raw.usage,
                    latency_s=latency_s,
                )

        if attempt == 0:
            current_user = (
                f"{user}\n\n"
                "<SCHEMA_VALIDATION_ERROR>\n"
                f"{validation_summary}\n"
                "</SCHEMA_VALIDATION_ERROR>\n"
                "請僅依上述驗證錯誤摘要修正格式，重新輸出符合指定 JSON Schema 的合法 JSON。"
            )
            continue

        latency_s = time.perf_counter() - start
        log_llm_call(
            provider=provider,
            model=model,
            prompt_version=prompt_version,
            usage=raw.usage,
            latency_s=latency_s,
            system_text=system,
            user_text=current_user,
            response_text=raw_text,
            outcome="output_invalid",
        )
        maybe_dump_debug(
            enabled=debug_dump,
            data_dir=data_dir,
            provider=provider,
            model=model,
            prompt_version=prompt_version,
            system_text=system,
            user_text=current_user,
            response_text=raw_text,
            outcome="output_invalid",
        )
        msg = f"LLM output failed strict {schema.__name__} validation after repair retry."
        raise LLMOutputInvalid(msg)

    msg = f"LLM output failed strict {schema.__name__} validation."  # pragma: no cover
    raise LLMOutputInvalid(msg)  # pragma: no cover
