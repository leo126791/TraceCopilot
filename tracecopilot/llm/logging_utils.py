"""Safe structured metadata logging and opt-in local debug dumps for LLM calls."""

from __future__ import annotations

import hashlib
import json
import logging
from datetime import UTC, datetime
from pathlib import Path
from uuid import uuid4

from tracecopilot.llm.client import Usage

logger = logging.getLogger("tracecopilot.llm")


def sha256_hex(text: str) -> str:
    """Return the SHA-256 hex digest of ``text`` without exposing raw content."""
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def log_llm_call(
    *,
    provider: str,
    model: str,
    prompt_version: str,
    usage: Usage,
    latency_s: float,
    system_text: str,
    user_text: str,
    response_text: str | None,
    outcome: str,
) -> None:
    """Log LLM call metadata only (never API keys, full prompts, or full responses)."""
    resp_len = len(response_text) if response_text is not None else 0
    resp_sha = sha256_hex(response_text) if response_text is not None else "none"
    logger.info(
        "llm_call provider=%s model=%s prompt_version=%s outcome=%s latency_s=%.4f "
        "input_tokens=%s output_tokens=%s system_len=%d system_sha256=%s "
        "user_len=%d user_sha256=%s response_len=%d response_sha256=%s",
        provider,
        model,
        prompt_version,
        outcome,
        latency_s,
        usage.input_tokens,
        usage.output_tokens,
        len(system_text),
        sha256_hex(system_text)[:12],
        len(user_text),
        sha256_hex(user_text)[:12],
        resp_len,
        resp_sha[:12],
    )


def maybe_dump_debug(
    *,
    enabled: bool,
    data_dir: Path,
    provider: str,
    model: str,
    prompt_version: str,
    system_text: str,
    user_text: str,
    response_text: str | None,
    outcome: str,
) -> Path | None:
    """Persist raw prompt/response to gitignored ``data/debug/`` ONLY when explicitly enabled."""
    if not enabled:
        return None
    debug_dir = data_dir / "debug"
    debug_dir.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    out_path = debug_dir / f"llm-{stamp}-{uuid4().hex[:8]}.json"
    payload = {
        "timestamp_utc": datetime.now(UTC).isoformat(),
        "provider": provider,
        "model": model,
        "prompt_version": prompt_version,
        "outcome": outcome,
        "system": system_text,
        "user": user_text,
        "response": response_text,
    }
    out_path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    return out_path
