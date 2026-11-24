"""OpenAI and OpenAI-compatible provider adapter (lazy-imports ``openai``)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from pydantic import BaseModel

from tracecopilot.llm.client import LLMResult, Usage
from tracecopilot.llm.providers.base import RawLLMResponse, run_structured_call


def _strip_markdown_json_fence(raw: str) -> str:
    stripped = raw.strip()
    if stripped.startswith("```"):
        lines = stripped.splitlines()
        if len(lines) >= 3 and lines[-1].strip() == "```":
            return "\n".join(lines[1:-1]).strip()
    return stripped


class OpenAILLMClient:
    """``LLMClient`` adapter backed by ``openai`` (supports custom OpenAI-compatible ``base_url``)."""

    def __init__(
        self,
        *,
        model: str,
        api_key: str | None = None,
        base_url: str | None = None,
        provider_name: str = "openai",
        use_response_format: bool = True,
        disable_thinking: bool = False,
        sdk_client: Any = None,
        retry_wait_s: float = 0.5,
        debug_dump: bool = False,
        data_dir: Path = Path("data"),
    ) -> None:
        self._model = model
        self._api_key = api_key
        self._base_url = base_url
        self._provider_name = provider_name
        self._use_response_format = use_response_format
        self._disable_thinking = disable_thinking
        self._sdk_client = sdk_client
        self._retry_wait_s = retry_wait_s
        self._debug_dump = debug_dump
        self._data_dir = data_dir

    def _get_client(self) -> Any:
        if self._sdk_client is not None:
            return self._sdk_client
        import openai

        kwargs: dict[str, Any] = {"api_key": self._api_key, "max_retries": 0}
        if self._base_url:
            kwargs["base_url"] = self._base_url
        return openai.OpenAI(**kwargs)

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
            effective_sys = sys_text
            req_kwargs: dict[str, Any] = {
                "model": self._model,
                "max_completion_tokens": req_max_tokens,
                "temperature": 0.0,
                "timeout": req_timeout,
            }
            if self._use_response_format:
                req_kwargs["response_format"] = {
                    "type": "json_schema",
                    "json_schema": {
                        "name": target_schema.__name__,
                        "schema": target_schema.model_json_schema(),
                        "strict": False,
                    },
                }
            else:
                schema_text = json.dumps(
                    target_schema.model_json_schema(),
                    ensure_ascii=False,
                    separators=(",", ":"),
                )
                effective_sys = (
                    f"{sys_text}\n\n"
                    "輸出格式補充規定：請僅輸出單一合法 JSON 物件，不要輸出 Markdown 程式碼區塊（```）或任何前後說明文字；"
                    "請依不重複之 pattern 合併撰寫重點紅旗（每種 pattern 至多 1 則、說明 1 至 2 句精要中文，"
                    "每則檢附 1 至 3 筆最具代表性之 evidence 交易，勿逐筆展開全部交易）；"
                    "每個 evidence 的 tx_hash 必須完整照抄 transactions 內之交易雜湊（不可填寫錢包地址）；"
                    "若 rule_findings 為空陣列，請將 red_flags 輸出為空陣列 [] 並於 case_summary_zh 精要說明。\n"
                    f"目標 JSON Schema：\n{schema_text}"
                )
            if self._disable_thinking:
                req_kwargs["extra_body"] = {"chat_template_kwargs": {"enable_thinking": False}}
            req_kwargs["messages"] = [
                {"role": "system", "content": effective_sys},
                {"role": "user", "content": usr_text},
            ]
            response = client.chat.completions.create(**req_kwargs)
            choices = getattr(response, "choices", None) or []
            content: str | None = None
            if choices:
                message = getattr(choices[0], "message", None)
                raw_content = getattr(message, "content", None)
                if isinstance(raw_content, str):
                    content = (
                        raw_content
                        if self._use_response_format
                        else _strip_markdown_json_fence(raw_content)
                    )
            usage_obj = getattr(response, "usage", None)
            usage = Usage(
                input_tokens=getattr(usage_obj, "prompt_tokens", None),
                output_tokens=getattr(usage_obj, "completion_tokens", None),
            )
            return RawLLMResponse(text=content, usage=usage)

        return run_structured_call(
            provider=self._provider_name,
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
