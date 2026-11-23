"""Versioned prompt loader for ``tracecopilot.llm``."""

from __future__ import annotations

from pathlib import Path

_PROMPTS_DIR = Path(__file__).resolve().parent


def load_prompt(name: str = "explain", version: str = "v1") -> tuple[str, str]:
    """Load ``<name>.<version>.md`` and return ``(prompt_text, prompt_version)``."""
    prompt_version = f"{name}.{version}"
    path = _PROMPTS_DIR / f"{prompt_version}.md"
    if not path.is_file():
        msg = f"Prompt file not found: {path.name}"
        raise FileNotFoundError(msg)
    return path.read_text(encoding="utf-8"), prompt_version
