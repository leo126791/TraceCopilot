"""OpenAI provider adapter (lazy-imports ``openai``)."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from pydantic import BaseModel

from tracecopilot.llm.client import LLMResult, Usage
from tracecopilot.llm.providers.base import RawLLMResponse, run_structured_call


class OpenAILLMClient:
    """``LLMClient`` adapter backed by ``openai`` with lazy SDK import."""

    def __init__(
        self,
        *,
        model: str,
        api_key: str | None = None,
        sdk_client: Any = None,
        retry_wait_s: float = 0.5,
        debug_dump: bool = False,
        data_dir: Path = Path("data"),
    ) -> None:
        self._model = model
        self._api_key = api_key
        self._sdk_client = sdk_client
        self._retry_wait_s = retry_wait_s
        self._debug_dump = debug_dump
        self._data_dir = data_dir

    def _get_client(self) -> Any:
        if self._sdk_client is not None:
            return self._sdk_client
        import openai

        return openai.OpenAI(api_key=self._api_key, max_retries=0)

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
            client = self._get_client()
            response = client.chat.completions.create(
                model=self._model,
                messages=[
                    {"role": "system", "content": sys_text},
                    {"role": "user", "content": usr_text},
                ],
                response_format={
                    "type": "json_schema",
                    "json_schema": {
                        "name": target_schema.__name__,
                        "schema": target_schema.model_json_schema(),
                        "strict": False,
                    },
                },
                max_completion_tokens=req_max_tokens,
                temperature=0.0,
                timeout=req_timeout,
            )
            choices = getattr(response, "choices", None) or []
            content: str | None = None
            if choices:
                message = getattr(choices[0], "message", None)
                raw_content = getattr(message, "content", None)
                content = raw_content if isinstance(raw_content, str) else None
            usage_obj = getattr(response, "usage", None)
            usage = Usage(
                input_tokens=getattr(usage_obj, "prompt_tokens", None),
                output_tokens=getattr(usage_obj, "completion_tokens", None),
            )
            return RawLLMResponse(text=content, usage=usage)

        return run_structured_call(
            provider="openai",
            model=self._model,
            system=system,
            user=user,
            schema=schema,
            prompt_version=prompt_version,
            timeout_s=timeout_s,
            max_output_tokens=max_output_tokens,
            invoke_raw=_invoke,
            retry_wait_s=self._retry_wait_s,
            debug_dump=self._debug_dump,
            data_dir=self._data_dir,
        )
