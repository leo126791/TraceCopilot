"""Core domain data models shared across TraceCopilot layers.

All cross-module data structures live in this module and are registered in
``tracecopilot.domain.registry.CONTRACTS`` so schema changes are tracked by
``make contracts``.
"""

from __future__ import annotations

from decimal import Decimal
from enum import StrEnum
from typing import Annotated, Literal

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, field_validator

PatternName = Literal[
    "smurfing",
    "peel_chain",
    "rapid_aggregation",
    "pass_through",
    "fresh_wallet_throughput",
    "baseline_spike",
    "baseline_spike_taint",
]
GroundingVerdict = Literal["verified", "unsupported", "out_of_scope"]
GroundingReason = Literal[
    "tx_hash_not_in_data",
    "transfer_not_found",
    "address_mismatch",
    "amount_mismatch",
    "time_mismatch",
    "out_of_scope",
    "unreferenced_tx_hash_in_text",
]
PipelineStatus = Literal["ok", "degraded", "failed"]


class Chain(StrEnum):
    """Supported MVP blockchains."""

    ETHEREUM = "ethereum"
    BITCOIN = "bitcoin"


class Provenance(BaseModel):
    """Audit metadata describing where and when a record was fetched."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    source_api: str
    fetched_at: AwareDatetime
    raw_ref: str


class EvmTransfer(BaseModel):
    """A normalized Ethereum value transfer (native ETH or ERC-20 token log)."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    kind: Literal["evm"] = "evm"
    tx_hash: str
    log_index: int | None
    block_time: AwareDatetime
    from_addr: str
    to_addr: str | None
    asset_symbol: str
    asset_contract: str | None
    decimals: int
    amount_raw: str
    amount: Decimal
    provenance: Provenance

    @field_validator("amount", mode="before")
    @classmethod
    def _reject_float_amount(cls, value: object) -> object:
        if isinstance(value, float):
            msg = "amount must be Decimal or decimal string, not float"
            raise ValueError(msg)
        return value


class BtcLeg(BaseModel):
    """A single Bitcoin transaction input or output leg (UTXO model)."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    index: int
    address: str | None
    value_sat: int


class BtcTransaction(BaseModel):
    """A normalized Bitcoin UTXO transaction preserving multi-input/multi-output legs."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    kind: Literal["btc"] = "btc"
    tx_hash: str
    confirmed: bool
    block_time: AwareDatetime | None
    inputs: list[BtcLeg]
    outputs: list[BtcLeg]
    provenance: Provenance


TransactionRecord = Annotated[EvmTransfer | BtcTransaction, Field(discriminator="kind")]


class Coverage(BaseModel):
    """Explicit scope and completeness record for fetched transaction data."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    requested: int
    returned: int
    complete: bool
    oldest: AwareDatetime | None
    newest: AwareDatetime | None
    first_seen_utc: AwareDatetime | None = None
    notes: list[str]


class CaseBundle(BaseModel):
    """Normalized investigation case input passed from ingest to downstream layers."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    case_id: str
    chain: Chain
    target_address: str
    evm_chain_id: int | None = None
    evm_network: str | None = None
    transactions: list[TransactionRecord]
    coverage: Coverage


class Finding(BaseModel):
    """Deterministic anomaly finding produced by the rule engine (never by an LLM)."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    pattern: PatternName
    tx_hashes: list[str]
    addresses: list[str]
    params: dict[str, str | int]
    score_contribution: int
    rule_version: str
    provisional: bool


class EvidenceRef(BaseModel):
    """A single on-chain transaction reference cited by an LLM explanation."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    tx_hash: str
    log_index: int | None = None
    from_addr: str | None = None
    to_addr: str | None = None
    asset_symbol: str | None = None
    amount: str | None = None
    time_utc: str | None = None


class RedFlag(BaseModel):
    """A structured suspicious-pattern explanation produced by the LLM."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    pattern: PatternName
    explanation_zh: str
    evidence: list[EvidenceRef] = Field(min_length=1)


class LLMExplanation(BaseModel):
    """Structured LLM output awaiting deterministic grounding verification."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    case_summary_zh: str
    red_flags: list[RedFlag]


class EvidenceCheck(BaseModel):
    """Deterministic verification outcome for one ``EvidenceRef``."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    evidence: EvidenceRef
    verdict: GroundingVerdict
    reasons: list[GroundingReason] = Field(default_factory=list)


class RedFlagGrounding(BaseModel):
    """Deterministic verification outcome for one ``RedFlag``."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    red_flag_index: int
    pattern: PatternName
    verdict: GroundingVerdict
    needs_human_review: bool
    evidence_checks: list[EvidenceCheck]
    unreferenced_hashes: list[str] = Field(default_factory=list)


class GroundingReport(BaseModel):
    """Full deterministic grounding report for an ``LLMExplanation``."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    case_id: str
    summary_verdict: GroundingVerdict
    summary_unreferenced_hashes: list[str] = Field(default_factory=list)
    red_flag_results: list[RedFlagGrounding]
    all_verified: bool
    review_items: list[str] = Field(default_factory=list)


class PipelineResult(BaseModel):
    """End-to-end pipeline output rendered by the UI without guessing internal state."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    status: PipelineStatus
    warnings: list[str] = Field(default_factory=list)
    bundle: CaseBundle | None = None
    findings: list[Finding] = Field(default_factory=list)
    risk_score: int | None = None
    explanation: LLMExplanation | None = None
    grounding: GroundingReport | None = None
    graph_html_path: str | None = None
    report_pdf_path: str | None = None
