"""Unit and PDF tests for STR draft report rendering (Jinja2 autoescape + WeasyPrint)."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from decimal import Decimal
from pathlib import Path

import pytest

from tracecopilot.domain import (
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
    Provenance,
    RedFlag,
    RedFlagGrounding,
)
from tracecopilot.report import (
    FIXED_FOOTER_DISCLAIMER,
    export_report_pdf,
    load_typology_reference,
    render_report_html,
)

REPO_ROOT = Path(__file__).resolve().parents[2]
TYPOLOGY_TOML = REPO_ROOT / "config" / "typology_reference.toml"

T0 = datetime(2026, 11, 14, 12, 0, 0, tzinfo=UTC)
TARGET_ETH = "0x" + "1" * 40
PEER_ETH = "0x" + "2" * 40
TX_1 = "0x" + "a" * 64
TX_FAKE = "0x" + "f" * 64
BTC_TARGET = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"
BTC_TX_1 = "1" * 64


def _prov(api: str = "etherscan_v2:tokentx") -> Provenance:
    return Provenance(source_api=api, fetched_at=T0, raw_ref="sha256:abcdef012345")


def _evm_bundle(*, complete: bool = True, malicious_note: str = "") -> CaseBundle:
    notes = [malicious_note] if malicious_note else []
    return CaseBundle(
        case_id="case-report-eth-001",
        chain=Chain.ETHEREUM,
        target_address=TARGET_ETH,
        transactions=[
            EvmTransfer(
                tx_hash=TX_1,
                log_index=0,
                block_time=T0,
                from_addr=TARGET_ETH,
                to_addr=PEER_ETH,
                asset_symbol="<script>alert(1)</script>",
                asset_contract="0xdac17f958d2ee523a2206206994597c13d831ec7",
                decimals=6,
                amount_raw="2500000",
                amount=Decimal("2.5"),
                provenance=_prov(),
            )
        ],
        coverage=Coverage(
            requested=50,
            returned=1,
            complete=complete,
            oldest=T0,
            newest=T0,
            notes=notes,
        ),
    )


def _btc_bundle() -> CaseBundle:
    return CaseBundle(
        case_id="case-report-btc-001",
        chain=Chain.BITCOIN,
        target_address=BTC_TARGET,
        transactions=[
            BtcTransaction(
                tx_hash=BTC_TX_1,
                confirmed=True,
                block_time=T0,
                inputs=[BtcLeg(index=0, address=BTC_TARGET, value_sat=100_000)],
                outputs=[
                    BtcLeg(index=0, address="3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy", value_sat=90_000),
                    BtcLeg(index=1, address=None, value_sat=0),
                ],
                provenance=_prov("blockstream_esplora:address_txs"),
            ),
            BtcTransaction(
                tx_hash="2" * 64,
                confirmed=False,
                block_time=None,
                inputs=[BtcLeg(index=0, address=BTC_TARGET, value_sat=50_000)],
                outputs=[BtcLeg(index=0, address="bc1qdest000", value_sat=49_000)],
                provenance=_prov("blockstream_esplora:address_txs"),
            ),
        ],
        coverage=Coverage(
            requested=25,
            returned=2,
            complete=True,
            oldest=T0,
            newest=T0 + timedelta(minutes=1),
            notes=["includes 1 unconfirmed mempool transaction"],
        ),
    )


def _finding() -> Finding:
    return Finding(
        pattern="smurfing",
        tx_hashes=[TX_1],
        addresses=[TARGET_ETH, PEER_ETH],
        params={"tx_count": 4, "total_amount": "100"},
        score_contribution=30,
        rule_version="0.1.0",
        provisional=True,
    )


def _explanation_and_mixed_grounding() -> tuple[LLMExplanation, GroundingReport]:
    ev_ok = EvidenceRef(tx_hash=TX_1, log_index=0, amount="2.5")
    ev_bad = EvidenceRef(tx_hash=TX_FAKE, amount="999")
    explanation = LLMExplanation(
        case_summary_zh="摘要包含未通過核對之敘述_DO_NOT_TRUST_SUMMARY",
        red_flags=[
            RedFlag(
                pattern="smurfing",
                explanation_zh="已核對之紅旗說明 <b>escaped</b>",
                evidence=[ev_ok],
            ),
            RedFlag(
                pattern="peel_chain",
                explanation_zh="未通過核對之捏造紅旗_UNVERIFIED_FLAG_TEXT",
                evidence=[ev_bad],
            ),
        ],
    )
    grounding = GroundingReport(
        case_id="case-report-eth-001",
        summary_verdict="unsupported",
        summary_unreferenced_hashes=[TX_FAKE],
        red_flag_results=[
            RedFlagGrounding(
                red_flag_index=0,
                pattern="smurfing",
                verdict="verified",
                needs_human_review=False,
                evidence_checks=[EvidenceCheck(evidence=ev_ok, verdict="verified")],
            ),
            RedFlagGrounding(
                red_flag_index=1,
                pattern="peel_chain",
                verdict="unsupported",
                needs_human_review=True,
                evidence_checks=[
                    EvidenceCheck(
                        evidence=ev_bad,
                        verdict="unsupported",
                        reasons=["tx_hash_not_in_data"],
                    )
                ],
            ),
        ],
        all_verified=False,
        review_items=[
            f"案件摘要出現資料中不存在之交易雜湊（待人工複核）：{TX_FAKE}",
            "紅旗 #2（peel_chain）狀態為 unsupported（待人工複核）：證據核對項目：tx_hash_not_in_data",
        ],
    )
    return explanation, grounding


def test_typology_reference_loads_and_handles_missing_file(tmp_path: Path) -> None:
    refs = load_typology_reference(TYPOLOGY_TOML)
    assert set(refs) == {
        "smurfing",
        "rapid_aggregation",
        "pass_through",
        "peel_chain",
        "fresh_wallet_throughput",
        "baseline_spike",
        "baseline_spike_taint",
    }
    assert refs["smurfing"].provisional is True
    assert load_typology_reference(tmp_path / "nonexistent.toml") == {}


def test_render_report_html_structure_grounding_gate_xss_and_attribution() -> None:
    bundle = _evm_bundle(complete=False, malicious_note="<script>evil_note()</script>")
    explanation, grounding = _explanation_and_mixed_grounding()

    html_out = render_report_html(
        bundle=bundle,
        findings=[_finding()],
        risk_score=30,
        explanation=explanation,
        grounding=grounding,
        typology_path=TYPOLOGY_TOML,
    )

    # All 7 required sections + fixed footer + Etherscan attribution.
    for section in (
        "案件摘要",
        "異常態樣",
        "交易佐證",
        "資料來源與擷取時間",
        "資料涵蓋範圍",
        "待確認事項",
        "簽核欄位",
        FIXED_FOOTER_DISCLAIMER,
        "Powered by Etherscan",
    ):
        assert section in html_out

    # UTC+8 display (12:00:00Z -> 20:00:00 UTC+8) and deterministic numbers from bundle.
    assert "2026-11-14 20:00:00 UTC+8" in html_out
    assert TX_1 in html_out
    assert "2.5" in html_out

    # Strict grounding gate: verified flag shown (escaped), unverified summary/flag suppressed!
    assert "已核對之紅旗說明 &lt;b&gt;escaped&lt;/b&gt;" in html_out
    assert "DO_NOT_TRUST_SUMMARY" not in html_out
    assert "UNVERIFIED_FLAG_TEXT" not in html_out
    assert "待人工複核" in html_out

    # Autoescape defense: raw <script> NEVER appears in rendered HTML.
    assert "<script>alert(1)</script>" not in html_out
    assert "<script>evil_note()</script>" not in html_out
    assert "&lt;script&gt;evil_note()&lt;/script&gt;" in html_out

    # Forbidden accusatory phrases absent.
    for forbidden in ("洗錢者", "犯罪者", "確認洗錢"):
        assert forbidden not in html_out


def test_ungrounded_explanation_without_grounding_report_is_never_rendered() -> None:
    bundle = _evm_bundle()
    explanation, _ = _explanation_and_mixed_grounding()

    # Passing explanation WITHOUT grounding MUST refuse to include any LLM narrative!
    html_out = render_report_html(
        bundle=bundle,
        findings=[_finding()],
        risk_score=30,
        explanation=explanation,
        grounding=None,
        typology_path=TYPOLOGY_TOML,
    )
    assert "DO_NOT_TRUST_SUMMARY" not in html_out
    assert "已核對之紅旗說明" not in html_out
    assert "UNVERIFIED_FLAG_TEXT" not in html_out
    assert "尚未通過證據核對" in html_out
    # Deterministic rule findings still appear normally.
    assert "疑似拆分打散" in html_out


def test_rule_only_mode_and_btc_rendering() -> None:
    btc_html = render_report_html(
        bundle=_btc_bundle(),
        findings=[],
        risk_score=0,
        explanation=None,
        grounding=None,
        typology_path=TYPOLOGY_TOML,
    )
    assert "未使用 LLM 解釋" in btc_html
    assert "Powered by Etherscan" not in btc_html
    assert "blockstream_esplora:address_txs" in btc_html
    assert "90000" in btc_html
    assert "未確認" in btc_html
    assert FIXED_FOOTER_DISCLAIMER in btc_html


@pytest.mark.pdf
def test_export_report_pdf_generates_valid_pdf_via_weasyprint(tmp_path: Path) -> None:
    pdf_path = tmp_path / "reports" / "str_draft.pdf"
    explanation, grounding = _explanation_and_mixed_grounding()
    written = export_report_pdf(
        bundle=_evm_bundle(),
        findings=[_finding()],
        risk_score=30,
        output_path=pdf_path,
        explanation=explanation,
        grounding=grounding,
        typology_path=TYPOLOGY_TOML,
    )
    assert written == pdf_path
    assert pdf_path.is_file()
    raw_bytes = pdf_path.read_bytes()
    assert raw_bytes.startswith(b"%PDF-")
    assert len(raw_bytes) > 5_000


def test_report_summarizes_giant_btc_batch_legs_with_disclosure() -> None:
    outputs = [
        BtcLeg(index=i, address=f"bc1qbatch{i:04d}0000000000000000000000000", value_sat=1000 + i)
        for i in range(49)
    ]
    outputs.append(BtcLeg(index=49, address=BTC_TARGET, value_sat=5))
    giant_tx = BtcTransaction(
        tx_hash=BTC_TX_1,
        confirmed=True,
        block_time=T0,
        inputs=[BtcLeg(index=0, address=BTC_TARGET, value_sat=500_000)],
        outputs=outputs,
        provenance=_prov("blockstream_esplora:address_txs"),
    )
    bundle = CaseBundle(
        case_id="case-report-btc-giant",
        chain=Chain.BITCOIN,
        target_address=BTC_TARGET,
        transactions=[giant_tx],
        coverage=Coverage(requested=25, returned=1, complete=True, oldest=T0, newest=T0, notes=[]),
    )
    html_out = render_report_html(
        bundle=bundle,
        findings=[],
        risk_score=0,
        explanation=None,
        grounding=None,
        typology_path=TYPOLOGY_TOML,
    )
    assert "另有 42 筆 UTXO，共 50 筆" in html_out
    assert BTC_TARGET in html_out
