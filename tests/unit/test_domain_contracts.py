"""Unit tests for domain contracts, model invariants, and test network guard."""

from __future__ import annotations

import socket
from datetime import UTC, datetime
from decimal import Decimal

import pytest
from pydantic import ValidationError

from tracecopilot.domain import (
    CONTRACTS,
    BtcLeg,
    BtcTransaction,
    CaseBundle,
    Chain,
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

UTC_NOW = datetime(2026, 11, 14, 12, 0, 0, tzinfo=UTC)


def _sample_provenance(source_api: str = "etherscan_v2:txlist") -> Provenance:
    return Provenance(
        source_api=source_api,
        fetched_at=UTC_NOW,
        raw_ref="sha256:0123456789abcdef",
    )


def _sample_evm_transfer() -> EvmTransfer:
    return EvmTransfer(
        tx_hash="0x" + "a" * 64,
        log_index=0,
        block_time=UTC_NOW,
        from_addr="0x" + "1" * 40,
        to_addr="0x" + "2" * 40,
        asset_symbol="USDT",
        asset_contract="0xdac17f958d2ee523a2206206994597c13d831ec7",
        decimals=6,
        amount_raw="1500000",
        amount=Decimal("1.5"),
        provenance=_sample_provenance("etherscan_v2:tokentx"),
    )


def _sample_btc_tx(*, confirmed: bool = True) -> BtcTransaction:
    return BtcTransaction(
        tx_hash="b" * 64,
        confirmed=confirmed,
        block_time=UTC_NOW if confirmed else None,
        inputs=[
            BtcLeg(index=0, address="bc1qinput0", value_sat=100_000),
            BtcLeg(index=1, address="bc1qinput1", value_sat=50_000),
        ],
        outputs=[
            BtcLeg(index=0, address="bc1qoutput0", value_sat=120_000),
            BtcLeg(index=1, address=None, value_sat=29_000),
        ],
        provenance=_sample_provenance("blockstream_esplora:address_txs"),
    )


def test_case_bundle_evm_and_btc_round_trip() -> None:
    evm_bundle = CaseBundle(
        case_id="case-eth-001",
        chain=Chain.ETHEREUM,
        target_address="0x" + "1" * 40,
        transactions=[_sample_evm_transfer()],
        coverage=Coverage(
            requested=50,
            returned=1,
            complete=True,
            oldest=UTC_NOW,
            newest=UTC_NOW,
            notes=[],
        ),
    )
    restored_evm = CaseBundle.model_validate_json(evm_bundle.model_dump_json())
    assert restored_evm == evm_bundle
    assert isinstance(restored_evm.transactions[0], EvmTransfer)
    assert restored_evm.transactions[0].amount == Decimal("1.5")

    btc_bundle = CaseBundle(
        case_id="case-btc-001",
        chain=Chain.BITCOIN,
        target_address="bc1qinput0",
        transactions=[_sample_btc_tx(confirmed=True), _sample_btc_tx(confirmed=False)],
        coverage=Coverage(
            requested=25,
            returned=2,
            complete=False,
            oldest=UTC_NOW,
            newest=UTC_NOW,
            notes=["unconfirmed transaction included without block_time"],
        ),
    )
    restored_btc = CaseBundle.model_validate_json(btc_bundle.model_dump_json())
    assert restored_btc == btc_bundle
    assert isinstance(restored_btc.transactions[1], BtcTransaction)
    assert restored_btc.transactions[1].block_time is None


def test_finding_llm_grounding_and_pipeline_models() -> None:
    tx_hash = "0x" + "a" * 64
    finding = Finding(
        pattern="smurfing",
        tx_hashes=[tx_hash],
        addresses=["0x" + "1" * 40],
        params={"tx_count": 5, "total_amount": "1500.00"},
        score_contribution=30,
        rule_version="0.1.0",
        provisional=True,
    )
    evidence = EvidenceRef(
        tx_hash=tx_hash,
        log_index=0,
        from_addr="0x" + "1" * 40,
        to_addr="0x" + "2" * 40,
        asset_symbol="USDT",
        amount="1.5",
        time_utc="2026-11-14T12:00:00Z",
    )
    explanation = LLMExplanation(
        case_summary_zh="疑似於短時間內分散轉出多筆資金，建議專責人員進一步複核。",
        red_flags=[
            RedFlag(
                pattern="smurfing",
                explanation_zh="交易紀錄顯示多筆小額轉出。",
                evidence=[evidence],
            )
        ],
    )
    grounding = GroundingReport(
        case_id="case-eth-001",
        summary_verdict="verified",
        red_flag_results=[
            RedFlagGrounding(
                red_flag_index=0,
                pattern="smurfing",
                verdict="verified",
                needs_human_review=False,
                evidence_checks=[EvidenceCheck(evidence=evidence, verdict="verified")],
            )
        ],
        all_verified=True,
    )
    result = PipelineResult(
        status="ok",
        findings=[finding],
        risk_score=30,
        explanation=explanation,
        grounding=grounding,
    )
    assert PipelineResult.model_validate_json(result.model_dump_json()) == result

    empty_explanation = LLMExplanation(
        case_summary_zh="未觀察到符合預設規則之異常態樣。",
        red_flags=[],
    )
    assert empty_explanation.red_flags == []


def test_contracts_registry_schemas_generate() -> None:
    expected = {
        "btc_leg",
        "btc_transaction",
        "case_bundle",
        "coverage",
        "evidence_check",
        "evidence_ref",
        "evm_transfer",
        "finding",
        "grounding_report",
        "llm_explanation",
        "pipeline_result",
        "provenance",
        "red_flag",
        "red_flag_grounding",
    }
    assert set(CONTRACTS) == expected
    for name, model in CONTRACTS.items():
        schema = model.model_json_schema()
        assert schema.get("type") == "object", f"{name} must produce an object schema"


def test_rejects_naive_datetime() -> None:
    naive = datetime(2026, 11, 14, 12, 0, 0)  # noqa: DTZ001  # intentional naive datetime negative test
    with pytest.raises(ValidationError):
        Provenance(source_api="etherscan_v2:txlist", fetched_at=naive, raw_ref="ref")


def test_rejects_float_amount() -> None:
    with pytest.raises(ValidationError):
        EvmTransfer(
            tx_hash="0x" + "a" * 64,
            log_index=None,
            block_time=UTC_NOW,
            from_addr="0x" + "1" * 40,
            to_addr="0x" + "2" * 40,
            asset_symbol="ETH",
            asset_contract=None,
            decimals=18,
            amount_raw="1500000000000000000",
            amount=1.5,  # type: ignore[arg-type]  # intentional float rejection test
            provenance=_sample_provenance(),
        )


def test_rejects_extra_fields_and_mutation() -> None:
    with pytest.raises(ValidationError):
        Provenance.model_validate(
            {
                "source_api": "etherscan_v2:txlist",
                "fetched_at": UTC_NOW,
                "raw_ref": "ref",
                "unexpected": "forbidden",
            }
        )

    prov = _sample_provenance()
    with pytest.raises(ValidationError):
        prov.raw_ref = "mutated"  # type: ignore[misc]  # intentional immutability test


def test_rejects_invalid_pattern_and_empty_evidence() -> None:
    with pytest.raises(ValidationError):
        Finding.model_validate(
            {
                "pattern": "unknown_pattern",
                "tx_hashes": [],
                "addresses": [],
                "params": {},
                "score_contribution": 10,
                "rule_version": "0.1.0",
                "provisional": True,
            }
        )

    with pytest.raises(ValidationError):
        RedFlag(pattern="smurfing", explanation_zh="缺少證據", evidence=[])


def test_network_is_blocked_in_unit_tests() -> None:
    with pytest.raises(RuntimeError, match="Real network access is blocked"):
        socket.getaddrinfo("example.com", 443)
