"""Pipeline helper orchestrating local AML reference & saved-case semantic retrieval."""

from __future__ import annotations

import logging
from pathlib import Path

from tracecopilot.config import AppConfig, ConfigError
from tracecopilot.domain import PipelineResult
from tracecopilot.llm import (
    DEFAULT_AML_REFERENCES_PATH,
    LLMUnavailable,
    ReferenceDoc,
    RetrievalSummary,
    SemanticClient,
    create_semantic_client,
    load_aml_reference_docs,
    retrieve_similar_context,
    summarize_saved_case_doc,
)
from tracecopilot.pipeline.storage import list_saved_cases, load_case_result

_LOGGER = logging.getLogger(__name__)
_MAX_SAVED_CASES_TO_INDEX = 40


def retrieve_case_references(
    result: PipelineResult,
    cfg: AppConfig,
    *,
    semantic_client: SemanticClient | None = None,
    aml_references_path: Path = DEFAULT_AML_REFERENCES_PATH,
    top_aml: int = 3,
    top_cases: int = 3,
) -> RetrievalSummary:
    """Retrieve relevant AML reference indicators and similar local saved cases.

    Strictly read-only & advisory: never mutates ``result``, rule scores, or grounding verdicts.
    """
    if result.bundle is None:
        msg = "目前案件缺少交易資料，無法執行語意檢索。"
        raise ConfigError(msg)

    client = semantic_client if semantic_client is not None else create_semantic_client(cfg.llm)
    if client is None:
        msg = (
            "目前選擇的提供者未設定 Embedding 模型；請改選支援向量檢索之提供者（例如 iai）"
            "並輸入對應 API Key。"
        )
        raise ConfigError(msg)

    aml_docs = load_aml_reference_docs(aml_references_path)
    saved_case_docs: list[ReferenceDoc] = []
    for path in list_saved_cases(cfg.data_dir)[:_MAX_SAVED_CASES_TO_INDEX]:
        try:
            saved_res = load_case_result(path)
        except Exception as exc:
            _LOGGER.debug("Skipping unreadable saved case %s: %s", path.name, type(exc).__name__)
            continue
        doc = summarize_saved_case_doc(saved_res)
        if doc is not None:
            saved_case_docs.append(doc)

    try:
        return retrieve_similar_context(
            client=client,
            bundle=result.bundle,
            findings=result.findings,
            aml_docs=aml_docs,
            saved_case_docs=saved_case_docs,
            top_aml=top_aml,
            top_cases=top_cases,
            timeout_s=min(cfg.llm.timeout_s, 45.0),
        )
    except (LLMUnavailable, TimeoutError, OSError) as exc:
        msg = f"向量檢索端點暫時無法連線或逾時（{exc}）。"
        raise ConfigError(msg) from exc
