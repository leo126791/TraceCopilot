"""LLM adapter interface, providers, versioned prompts, and input sanitization."""

from tracecopilot.llm.client import (
    LLMClient,
    LLMOutputInvalid,
    LLMResult,
    LLMUnavailable,
    Usage,
)
from tracecopilot.llm.explainer import explain_case
from tracecopilot.llm.factory import create_llm_client, create_semantic_client
from tracecopilot.llm.prompts import load_prompt
from tracecopilot.llm.providers import (
    FakeLLMCall,
    FakeLLMClient,
    GeminiLLMClient,
    OpenAILLMClient,
)
from tracecopilot.llm.qa import (
    CaseQAAnswer,
    answer_case_question_with_llm,
    sanitize_question_text,
)
from tracecopilot.llm.retrieval import (
    DEFAULT_AML_REFERENCES_PATH,
    FakeSemanticClient,
    OpenAISemanticClient,
    ReferenceDoc,
    RetrievalSummary,
    RetrievedMatch,
    SemanticClient,
    build_case_query_text,
    cosine_similarity,
    load_aml_reference_docs,
    retrieve_similar_context,
    summarize_saved_case_doc,
)
from tracecopilot.llm.sanitize import (
    INVALID_ASSET_PLACEHOLDER,
    build_explanation_input,
    sanitize_token_text,
)

__all__ = [
    "DEFAULT_AML_REFERENCES_PATH",
    "INVALID_ASSET_PLACEHOLDER",
    "CaseQAAnswer",
    "FakeLLMCall",
    "FakeLLMClient",
    "FakeSemanticClient",
    "GeminiLLMClient",
    "LLMClient",
    "LLMOutputInvalid",
    "LLMResult",
    "LLMUnavailable",
    "OpenAILLMClient",
    "OpenAISemanticClient",
    "ReferenceDoc",
    "RetrievalSummary",
    "RetrievedMatch",
    "SemanticClient",
    "Usage",
    "answer_case_question_with_llm",
    "build_case_query_text",
    "build_explanation_input",
    "cosine_similarity",
    "create_llm_client",
    "create_semantic_client",
    "explain_case",
    "load_aml_reference_docs",
    "load_prompt",
    "retrieve_similar_context",
    "sanitize_question_text",
    "sanitize_token_text",
    "summarize_saved_case_doc",
]
