"""Deterministic in-memory FakeLLMClient for offline unit and adversarial testing."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

from pydantic import BaseModel

from tracecopilot.llm.client import LLMResult, Usage
from tracecopilot.llm.providers.base import RawLLMResponse, run_structured_call

FakeOutcome = str | BaseModel | Exception | None


@dataclass(frozen=True)
class FakeLLMCall:
    """Recorded invocation captured by ``FakeLLMClient``."""

    system: str
    user: str
    schema_name: str
    prompt_version: str
    timeout_s: float
    max_output_tokens: int


class FakeLLMClient:
    """Scriptable offline ``LLMClient`` that never touches the network."""

    def __init__(
        self,
        outcomes: Sequence[FakeOutcome],
        *,
        provider: str = "fake",
        model: str = "fake-model",
        debug_dump: bool = False,
        data_dir: Path = Path("data"),
    ) -> None:
        self._outcomes: list[FakeOutcome] = list(outcomes)
        self._provider = provider
        self._model = model
        self._debug_dump = debug_dump
        self._data_dir = data_dir
        self.calls: list[FakeLLMCall] = []

    def generate_structured[T: BaseModel](
        self,
        *,
        system: str,
        user: str,
        schema: type[T],
        prompt_version: str,
        timeout_s: float,
        max_output_tokens: int,
    ) -> LLMResult[T]:
        def _invoke(
            sys_text: str,
            usr_text: str,
            target_schema: type[T],
            req_timeout: float,
            req_max_tokens: int,
        ) -> RawLLMResponse:
            self.calls.append(
                FakeLLMCall(
                    system=sys_text,
                    user=usr_text,
                    schema_name=target_schema.__name__,
                    prompt_version=prompt_version,
                    timeout_s=req_timeout,
                    max_output_tokens=req_max_tokens,
                )
            )
            if not self._outcomes:
                msg = "FakeLLMClient has no remaining queued outcomes."
                raise RuntimeError(msg)
            outcome = self._outcomes.pop(0)
            if isinstance(outcome, Exception):
                raise outcome
            text = outcome.model_dump_json() if isinstance(outcome, BaseModel) else outcome
            return RawLLMResponse(text=text, usage=Usage(input_tokens=0, output_tokens=0))

        return run_structured_call(
            provider=self._provider,
            model=self._model,
            system=system,
            user=user,
            schema=schema,
            prompt_version=prompt_version,
            timeout_s=timeout_s,
            max_output_tokens=max_output_tokens,
            invoke_raw=_invoke,
            retry_wait_s=0.0,
            debug_dump=self._debug_dump,
            data_dir=self._data_dir,
        )
