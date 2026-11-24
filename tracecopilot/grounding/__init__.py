"""Deterministic evidence grounding verifier (never calls an LLM)."""

from tracecopilot.grounding.verifier import (
    extract_tx_hashes,
    verify_evidence_claim,
    verify_explanation,
)

__all__ = [
    "extract_tx_hashes",
    "verify_evidence_claim",
    "verify_explanation",
]
