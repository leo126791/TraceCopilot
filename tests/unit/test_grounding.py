"""Unit and adversarial tests for the deterministic grounding verifier."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from decimal import Decimal

import pytest

from tracecopilot.domain import (
    BtcLeg,
    BtcTransaction,
    CaseBundle,
    Chain,
    Coverage,
    EvidenceRef,
    EvmTransfer,
    LLMExplanation,
    Provenance,
    RedFlag,
)
from tracecopilot.grounding import extract_tx_hashes, verify_explanation

T0 = datetime(2026, 11, 14, 12, 0, 0, tzinfo=UTC)
TX_ETH_1 = "0x" + "a" * 64
TX_ETH_2 = "0x" + "b" * 64
TX_FAKE_ETH = "0x" + "f" * 64
TX_BTC_1 = "c" * 64
TX_BTC_UNCONFIRMED = "d" * 64
TX_FAKE_BTC = "e" * 64

ADDR_1 = "0x" + "1" * 40
ADDR_2 = "0x" + "2" * 40
ADDR_3 = "0x" + "3" * 40


def _prov(source_api: str = "etherscan_v2:tokentx") -> Provenance:
    return Provenance(source_api=source_api, fetched_at=T0, raw_ref="sha256:fixture")


def _evm_bundle(
    *,
    transfers: list[EvmTransfer] | None = None,
    coverage_oldest: datetime | None = T0,
    coverage_newest: datetime | None = T0 + timedelta(hours=1),
) -> CaseBundle:
    if transfers is None:
        transfers = [
            EvmTransfer(
                tx_hash=TX_ETH_1,
                log_index=None,
                block_time=T0,
                from_addr=ADDR_1,
                to_addr=ADDR_2,
                asset_symbol="ETH",
                asset_contract=None,
                decimals=18,
                amount_raw="1000000000000000000",
                amount=Decimal("1"),
                provenance=_prov("etherscan_v2:txlist"),
            ),
            EvmTransfer(
                tx_hash=TX_ETH_1,
                log_index=3,
                block_time=T0,
                from_addr=ADDR_1,
                to_addr=ADDR_3,
                asset_symbol="USDT",
                asset_contract="0xdac17f958d2ee523a2206206994597c13d831ec7",
                decimals=6,
                amount_raw="1500000",
                amount=Decimal("1.5"),
                provenance=_prov("etherscan_v2:tokentx"),
            ),
            EvmTransfer(
                tx_hash=TX_ETH_2,
                log_index=None,
                block_time=T0 + timedelta(minutes=10),
                from_addr=ADDR_1,
                to_addr=None,
                asset_symbol="ETH",
                asset_contract=None,
                decimals=18,
                amount_raw="0",
                amount=Decimal("0"),
                provenance=_prov("etherscan_v2:txlist"),
            ),
        ]
    return CaseBundle(
        case_id="case-eth-grounding",
        chain=Chain.ETHEREUM,
        target_address=ADDR_1,
        transactions=list(transfers),
        coverage=Coverage(
            requested=50,
            returned=len(transfers),
            complete=True,
            oldest=coverage_oldest,
            newest=coverage_newest,
            notes=[],
        ),
    )


def _btc_bundle() -> CaseBundle:
    tx_confirmed = BtcTransaction(
        tx_hash=TX_BTC_1,
        confirmed=True,
        block_time=T0,
        inputs=[
            BtcLeg(index=0, address="bc1qinput0", value_sat=100_000),
            BtcLeg(index=1, address="bc1qinput1", value_sat=50_000),
        ],
        outputs=[
            BtcLeg(index=0, address="bc1qrecipient0", value_sat=120_000),
            BtcLeg(index=1, address="bc1qchange0", value_sat=29_000),
        ],
        provenance=_prov("blockstream_esplora:address_txs"),
    )
    tx_unconfirmed = BtcTransaction(
        tx_hash=TX_BTC_UNCONFIRMED,
        confirmed=False,
        block_time=None,
        inputs=[BtcLeg(index=0, address="bc1qinput0", value_sat=60_000)],
        outputs=[BtcLeg(index=0, address="bc1qrecipient1", value_sat=59_000)],
        provenance=_prov("blockstream_esplora:address_txs"),
    )
    return CaseBundle(
        case_id="case-btc-grounding",
        chain=Chain.BITCOIN,
        target_address="bc1qinput0",
        transactions=[tx_confirmed, tx_unconfirmed],
        coverage=Coverage(
            requested=25,
            returned=2,
            complete=True,
            oldest=T0,
            newest=T0 + timedelta(hours=1),
            notes=[],
        ),
    )


def test_valid_evm_explanation_with_mixed_case_and_timezone_offset() -> None:
    bundle = _evm_bundle()
    explanation = LLMExplanation(
        case_summary_zh=f"檢視交易 {TX_ETH_1.upper()} 後，疑似存在異常分散移轉，建議複核。",
        red_flags=[
            RedFlag(
                pattern="smurfing",
                explanation_zh=f"交易{TX_ETH_1}轉出 1.5 USDT。",
                evidence=[
                    EvidenceRef(
                        tx_hash=TX_ETH_1.upper(),
                        log_index=3,
                        from_addr=ADDR_1.upper(),
                        to_addr=ADDR_3.upper(),
                        asset_symbol="usdt",
                        amount="1.500000",
                        time_utc="2026-11-14T20:00:00+08:00",
                    )
                ],
            )
        ],
    )

    report = verify_explanation(bundle, explanation)
    assert report.all_verified is True
    assert report.summary_verdict == "verified"
    assert report.summary_unreferenced_hashes == []
    assert report.review_items == []
    assert len(report.red_flag_results) == 1
    rf = report.red_flag_results[0]
    assert rf.verdict == "verified"
    assert rf.needs_human_review is False
    assert rf.evidence_checks[0].verdict == "verified"
    assert rf.evidence_checks[0].reasons == []
    # Determinism check
    assert verify_explanation(bundle, explanation) == report


def test_valid_empty_red_flags_and_omitted_log_index_matching() -> None:
    bundle = _evm_bundle()
    empty_exp = LLMExplanation(case_summary_zh="查無明顯異常態樣。", red_flags=[])
    empty_report = verify_explanation(bundle, empty_exp)
    assert empty_report.all_verified is True
    assert empty_report.red_flag_results == []

    # Without log_index or asset_symbol, verifier matches the exact transfer by fields.
    implicit_exp = LLMExplanation(
        case_summary_zh="發現疑似移轉。",
        red_flags=[
            RedFlag(
                pattern="pass_through",
                explanation_zh="該筆移轉金額為 1.5。",
                evidence=[
                    EvidenceRef(
                        tx_hash=TX_ETH_1,
                        from_addr=ADDR_1,
                        to_addr=ADDR_3,
                        amount="1.5",
                        time_utc="2026-11-14T12:00:00Z",
                    )
                ],
            )
        ],
    )
    report = verify_explanation(bundle, implicit_exp)
    assert report.all_verified is True


def test_adversarial_fabricated_tx_hash_and_transfer_not_found() -> None:
    bundle = _evm_bundle()
    explanation = LLMExplanation(
        case_summary_zh="疑似拆分移轉。",
        red_flags=[
            RedFlag(
                pattern="smurfing",
                explanation_zh="引用不存在的交易雜湊。",
                evidence=[EvidenceRef(tx_hash=TX_FAKE_ETH)],
            ),
            RedFlag(
                pattern="peel_chain",
                explanation_zh="引用錯誤的 log_index 與代幣組合。",
                evidence=[
                    EvidenceRef(tx_hash=TX_ETH_1, log_index=99),
                    EvidenceRef(tx_hash=TX_ETH_1, log_index=3, asset_symbol="ETH"),
                ],
            ),
        ],
    )

    report = verify_explanation(bundle, explanation)
    assert report.all_verified is False
    assert report.red_flag_results[0].verdict == "unsupported"
    assert report.red_flag_results[0].needs_human_review is True
    assert report.red_flag_results[0].evidence_checks[0].reasons == ["tx_hash_not_in_data"]

    assert report.red_flag_results[1].verdict == "unsupported"
    assert report.red_flag_results[1].evidence_checks[0].reasons == ["transfer_not_found"]
    assert report.red_flag_results[1].evidence_checks[1].reasons == ["transfer_not_found"]
    assert len(report.review_items) >= 2


@pytest.mark.parametrize(
    ("bad_amount", "expected_reason"),
    [
        ("1.500001", "amount_mismatch"),
        ("1.499999", "amount_mismatch"),
        ("not-a-number", "amount_mismatch"),
        ("NaN", "amount_mismatch"),
        ("Infinity", "amount_mismatch"),
    ],
)
def test_adversarial_amount_zero_tolerance(bad_amount: str, expected_reason: str) -> None:
    bundle = _evm_bundle()
    explanation = LLMExplanation(
        case_summary_zh="疑似拆分。",
        red_flags=[
            RedFlag(
                pattern="smurfing",
                explanation_zh="金額略有誤差。",
                evidence=[
                    EvidenceRef(
                        tx_hash=TX_ETH_1,
                        log_index=3,
                        asset_symbol="USDT",
                        amount=bad_amount,
                    )
                ],
            )
        ],
    )
    report = verify_explanation(bundle, explanation)
    assert report.all_verified is False
    assert report.red_flag_results[0].verdict == "unsupported"
    assert report.red_flag_results[0].evidence_checks[0].reasons == [expected_reason]


@pytest.mark.parametrize(
    "bad_time",
    [
        "2026-11-14T12:00:01Z",  # off by 1 second
        "2026-11-14T11:59:59Z",  # off by 1 second
        "2026-11-14T12:00:00",  # naive datetime without timezone
        "not-a-timestamp",
    ],
)
def test_adversarial_time_zero_tolerance(bad_time: str) -> None:
    bundle = _evm_bundle()
    explanation = LLMExplanation(
        case_summary_zh="疑似快速歸集。",
        red_flags=[
            RedFlag(
                pattern="rapid_aggregation",
                explanation_zh="時間有 1 秒差異或格式錯誤。",
                evidence=[
                    EvidenceRef(
                        tx_hash=TX_ETH_1,
                        log_index=3,
                        time_utc=bad_time,
                    )
                ],
            )
        ],
    )
    report = verify_explanation(bundle, explanation)
    assert report.all_verified is False
    assert report.red_flag_results[0].verdict == "unsupported"
    assert report.red_flag_results[0].evidence_checks[0].reasons == ["time_mismatch"]


def test_adversarial_address_mismatch_and_contract_creation_null_to_addr() -> None:
    bundle = _evm_bundle()
    explanation = LLMExplanation(
        case_summary_zh="疑似異常地址移轉。",
        red_flags=[
            RedFlag(
                pattern="pass_through",
                explanation_zh="地址不符。",
                evidence=[
                    EvidenceRef(
                        tx_hash=TX_ETH_1,
                        log_index=3,
                        from_addr=ADDR_2,
                        to_addr=ADDR_3,
                    ),
                    EvidenceRef(
                        tx_hash=TX_ETH_2,
                        from_addr=ADDR_1,
                        to_addr=ADDR_2,  # tx_eth_2 has to_addr=None (contract creation)
                    ),
                ],
            )
        ],
    )
    report = verify_explanation(bundle, explanation)
    assert report.all_verified is False
    checks = report.red_flag_results[0].evidence_checks
    assert checks[0].reasons == ["address_mismatch"]
    assert checks[1].reasons == ["address_mismatch"]


def test_adversarial_unreferenced_hashes_in_narrative_and_summary() -> None:
    bundle = _evm_bundle()
    # EvidenceRef is 100% valid, but narrative sneaks in fabricated 64-hex hashes
    # directly adjacent to Chinese characters (both with and without 0x prefix).
    bare_fake = "9" * 64
    explanation = LLMExplanation(
        case_summary_zh=f"摘要中夾帶不存在雜湊{TX_FAKE_ETH}與正常雜湊{TX_ETH_1}。",
        red_flags=[
            RedFlag(
                pattern="smurfing",
                explanation_zh=f"敘述中夾帶未佐證雜湊{bare_fake}，且重複{bare_fake}。",
                evidence=[
                    EvidenceRef(
                        tx_hash=TX_ETH_1,
                        log_index=3,
                        from_addr=ADDR_1,
                        to_addr=ADDR_3,
                        asset_symbol="USDT",
                        amount="1.5",
                        time_utc="2026-11-14T12:00:00Z",
                    )
                ],
            )
        ],
    )
    report = verify_explanation(bundle, explanation)
    assert report.all_verified is False
    assert report.summary_verdict == "unsupported"
    assert report.summary_unreferenced_hashes == [TX_FAKE_ETH]

    rf = report.red_flag_results[0]
    assert rf.evidence_checks[0].verdict == "verified"
    assert rf.verdict == "unsupported"
    assert rf.needs_human_review is True
    assert rf.unreferenced_hashes == [bare_fake]
    assert len(report.review_items) == 2

    # Ensure 40-hex Ethereum addresses are NOT falsely extracted as 64-hex TxHashes.
    assert extract_tx_hashes(f"地址 {ADDR_1} 不應被當成 TxHash") == []
    # Ensure 65-hex strings are NOT partially sliced into 64-hex TxHashes.
    assert extract_tx_hashes("a" * 65) == []


def test_out_of_scope_coverage_verdict() -> None:
    old_tx = EvmTransfer(
        tx_hash=TX_ETH_1,
        log_index=0,
        block_time=T0 - timedelta(days=5),
        from_addr=ADDR_1,
        to_addr=ADDR_2,
        asset_symbol="USDT",
        asset_contract="0xdac17f958d2ee523a2206206994597c13d831ec7",
        decimals=6,
        amount_raw="1000000",
        amount=Decimal("1"),
        provenance=_prov(),
    )
    bundle = _evm_bundle(
        transfers=[old_tx],
        coverage_oldest=T0,
        coverage_newest=T0 + timedelta(days=1),
    )
    explanation = LLMExplanation(
        case_summary_zh="引用範圍外交易。",
        red_flags=[
            RedFlag(
                pattern="pass_through",
                explanation_zh="交易時間早於涵蓋範圍。",
                evidence=[
                    EvidenceRef(
                        tx_hash=TX_ETH_1,
                        log_index=0,
                        from_addr=ADDR_1,
                        to_addr=ADDR_2,
                        amount="1",
                    )
                ],
            ),
            RedFlag(
                pattern="smurfing",
                explanation_zh="同時金額不符又在範圍外。",
                evidence=[
                    EvidenceRef(
                        tx_hash=TX_ETH_1,
                        log_index=0,
                        amount="2",
                    )
                ],
            ),
        ],
    )
    report = verify_explanation(bundle, explanation)
    assert report.all_verified is False
    rf0 = report.red_flag_results[0]
    assert rf0.verdict == "out_of_scope"
    assert rf0.needs_human_review is True
    assert rf0.evidence_checks[0].reasons == ["out_of_scope"]

    rf1 = report.red_flag_results[1]
    assert rf1.verdict == "unsupported"
    assert rf1.evidence_checks[0].reasons == ["amount_mismatch", "out_of_scope"]


def test_btc_utxo_grounding_positive_and_adversarial() -> None:
    bundle = _btc_bundle()
    explanation = LLMExplanation(
        case_summary_zh=f"比特幣交易 {TX_BTC_1} 含多輸入多輸出。",
        red_flags=[
            RedFlag(
                pattern="peel_chain",
                explanation_zh="正確對應輸入與輸出地址及對應 satoshi 金額。",
                evidence=[
                    EvidenceRef(
                        tx_hash=TX_BTC_1,
                        from_addr="BC1QINPUT0",
                        to_addr="bc1qrecipient0",
                        asset_symbol="BTC",
                        amount="120000",
                        time_utc="2026-11-14T12:00:00Z",
                    ),
                    EvidenceRef(
                        tx_hash=TX_BTC_UNCONFIRMED,
                        from_addr="bc1qinput0",
                        amount="60000",
                    ),
                ],
            ),
            RedFlag(
                pattern="smurfing",
                explanation_zh="引用找零金額 29000 卻指向收款地址 bc1qrecipient0。",
                evidence=[
                    EvidenceRef(
                        tx_hash=TX_BTC_1,
                        from_addr="bc1qinput0",
                        to_addr="bc1qrecipient0",
                        amount="29000",  # belongs to bc1qchange0, NOT input0 or recipient0
                    )
                ],
            ),
            RedFlag(
                pattern="rapid_aggregation",
                explanation_zh="把輸出地址誤填成輸入地址，且對未確認交易捏造時間。",
                evidence=[
                    EvidenceRef(
                        tx_hash=TX_BTC_1,
                        from_addr="bc1qrecipient0",  # output, not input
                    ),
                    EvidenceRef(
                        tx_hash=TX_BTC_UNCONFIRMED,
                        time_utc="2026-11-14T12:00:00Z",  # unconfirmed tx has block_time=None
                    ),
                    EvidenceRef(
                        tx_hash=TX_BTC_1,
                        log_index=0,  # invalid for BTC
                    ),
                    EvidenceRef(
                        tx_hash=TX_BTC_1,
                        asset_symbol="USDT",  # invalid for BTC
                    ),
                ],
            ),
        ],
    )

    report = verify_explanation(bundle, explanation)
    assert report.all_verified is False

    # Red flag 0: fully verified (mixed case preserved across verified + unverified flags)
    assert report.red_flag_results[0].verdict == "verified"
    assert report.red_flag_results[0].needs_human_review is False

    # Red flag 1: wrong leg amount
    assert report.red_flag_results[1].verdict == "unsupported"
    assert report.red_flag_results[1].evidence_checks[0].reasons == ["amount_mismatch"]

    # Red flag 2: multiple BTC mismatches
    rf2_checks = report.red_flag_results[2].evidence_checks
    assert rf2_checks[0].reasons == ["address_mismatch"]
    assert rf2_checks[1].reasons == ["time_mismatch"]
    assert rf2_checks[2].reasons == ["transfer_not_found"]
    assert rf2_checks[3].reasons == ["transfer_not_found"]


def test_btc_additional_leg_and_out_of_scope_cases() -> None:
    bundle = _btc_bundle()
    out_of_scope_bundle = bundle.model_copy(
        update={
            "coverage": Coverage(
                requested=25,
                returned=2,
                complete=True,
                oldest=T0 + timedelta(minutes=1),
                newest=T0 + timedelta(hours=1),
                notes=[],
            )
        }
    )
    explanation = LLMExplanation(
        case_summary_zh="測試 BTC 額外邊界條件。",
        red_flags=[
            RedFlag(
                pattern="pass_through",
                explanation_zh="僅提供 to_addr 或省略地址核對金額，且處於涵蓋範圍外。",
                evidence=[
                    EvidenceRef(tx_hash=TX_BTC_1, to_addr="bc1qrecipient0", amount="120000"),
                    EvidenceRef(tx_hash=TX_BTC_1, amount="50000"),
                ],
            ),
            RedFlag(
                pattern="smurfing",
                explanation_zh="不存在的輸出地址。",
                evidence=[
                    EvidenceRef(tx_hash=TX_BTC_1, to_addr="bc1qnonexistent"),
                ],
            ),
        ],
    )
    report = verify_explanation(out_of_scope_bundle, explanation)
    assert report.all_verified is False
    assert report.red_flag_results[0].verdict == "out_of_scope"
    assert report.red_flag_results[0].evidence_checks[0].reasons == ["out_of_scope"]
    assert report.red_flag_results[0].evidence_checks[1].reasons == ["out_of_scope"]
    assert report.red_flag_results[1].verdict == "unsupported"
    assert report.red_flag_results[1].evidence_checks[0].reasons == [
        "address_mismatch",
        "out_of_scope",
    ]
