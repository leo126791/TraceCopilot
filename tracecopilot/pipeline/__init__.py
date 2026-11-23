"""End-to-end investigation pipeline orchestration and graceful degradation."""

from tracecopilot.llm import RetrievalSummary, RetrievedMatch
from tracecopilot.pipeline.retrieval import retrieve_case_references
from tracecopilot.pipeline.runner import run_investigation
from tracecopilot.pipeline.storage import list_saved_cases, load_case_result, save_case_result

__all__ = [
    "RetrievalSummary",
    "RetrievedMatch",
    "list_saved_cases",
    "load_case_result",
    "retrieve_case_references",
    "run_investigation",
    "save_case_result",
]
