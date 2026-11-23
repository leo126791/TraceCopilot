"""Google Gemini provider adapter (lazy-imports ``google.genai``)."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from pydantic import BaseModel

from tracecopilot.llm.client import LLMResult, Usage
from tracecopilot.llm.providers.base import RawLLMResponse, run_structured_call


class GeminiLLMClient:
    """``LLMClient`` adapter backed by ``google-genai`` with lazy SDK import."""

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

    def _use_vertex_express(self) -> bool:
        return bool(self._api_key and self._api_key.startswith("AQ."))

    def _get_client(self, timeout_s: float) -> Any:
        if self._sdk_client is not None:
            return self._sdk_client
        from google import genai
        from google.genai import types

        timeout_ms = max(1, int(timeout_s * 1000))
        return genai.Client(
            vertexai=self._use_vertex_express(),
            api_key=self._api_key,
            http_options=types.HttpOptions(timeout=timeout_ms),
        )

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
            client = self._get_client(req_timeout)
            config: dict[str, Any] = {
                "system_instruction": sys_text,
                "response_mime_type": "application/json",
                "response_json_schema": target_schema.model_json_schema(),
                "max_output_tokens": req_max_tokens,
                "temperature": 0.0,
            }
            response = client.models.generate_content(
                model=self._model,
                contents=usr_text,
                config=config,
            )
            usage_meta = getattr(response, "usage_metadata", None)
            usage = Usage(
                input_tokens=getattr(usage_meta, "prompt_token_count", None),
                output_tokens=getattr(usage_meta, "candidates_token_count", None),
            )
            text = getattr(response, "text", None)
            return RawLLMResponse(text=text if isinstance(text, str) else None, usage=usage)

        return run_structured_call(
            provider="gemini",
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
