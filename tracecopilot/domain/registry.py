"""Registry of cross-module pydantic contracts tracked by ``scripts/check_contracts.py``."""

from __future__ import annotations

from pydantic import BaseModel

from tracecopilot.domain.models import (
    BtcLeg,
    BtcTransaction,
    CaseBundle,
    Coverage,
    EvidenceCheck,
    EvidenceRef,
    EvmTransfer,
    Finding,
    GroundingReport,
    LLMExplanation,
    PipelineResult,
    Provenance,
    RedFlag,
    RedFlagGrounding,
)

CONTRACTS: dict[str, type[BaseModel]] = {
    "btc_leg": BtcLeg,
    "btc_transaction": BtcTransaction,
    "case_bundle": CaseBundle,
    "coverage": Coverage,
    "evidence_check": EvidenceCheck,
    "evidence_ref": EvidenceRef,
    "evm_transfer": EvmTransfer,
    "finding": Finding,
    "grounding_report": GroundingReport,
    "llm_explanation": LLMExplanation,
    "pipeline_result": PipelineResult,
    "provenance": Provenance,
    "red_flag": RedFlag,
    "red_flag_grounding": RedFlagGrounding,
}
