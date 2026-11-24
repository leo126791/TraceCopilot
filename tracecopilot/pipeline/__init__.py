"""End-to-end investigation pipeline orchestration and graceful degradation."""

from tracecopilot.llm import RetrievalSummary, RetrievedMatch
from tracecopilot.pipeline.retrieval import retrieve_case_references
from tracecopilot.pipeline.runner import run_investigation
from tracecopilot.pipeline.storage import list_saved_cases, load_case_result, save_case_result
from tracecopilot.pipeline.tags import (
    TAG_CATEGORIES,
    AddressTag,
    delete_address_tag,
    load_address_tags,
    normalize_tag_key,
    upsert_address_tag,
)

__all__ = [
    "TAG_CATEGORIES",
    "AddressTag",
    "RetrievalSummary",
    "RetrievedMatch",
    "delete_address_tag",
    "list_saved_cases",
    "load_address_tags",
    "load_case_result",
    "normalize_tag_key",
    "retrieve_case_references",
    "run_investigation",
    "save_case_result",
    "upsert_address_tag",
]
