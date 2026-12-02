"""Unit tests for offline canonical bridge contract detection and Etherscan V2 multi-chain scan."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from decimal import Decimal
from pathlib import Path
from typing import Any

import pytest
import responses
from pydantic import SecretStr

from tracecopilot.config import (
    AppConfig,
    ConfigError,
    DataSourceConfig,
    EvmChainSpec,
    LLMConfig,
    RuleConfig,
)
from tracecopilot.detect import (
    detect_bridge_interactions,
    load_evm_bridges,
    run_forensics_analysis,
)
from tracecopilot.domain import (
    BtcLeg,
    BtcTransaction,
    CaseBundle,
    Chain,
    Coverage,
    EvmTransfer,
    PipelineResult,
    Provenance,
)
from tracecopilot.pipeline import (
    EvmChainProbeHit,
    build_evidence_package,
    load_benchmark_case,
    scan_evm_multichain_activity,
)
from tracecopilot.ui import app as ui_app
from tracecopilot.ui import (
    build_bridge_alert_rows,
    build_bridge_catalog_rows,
    build_flow_motivation_rows,
    build_multichain_scan_rows,
)

T0 = datetime(2026, 12, 1, 8, 0, 0, tzinfo=UTC)
T1 = T0 + timedelta(minutes=15)
TARGET_ETH = "0x" + "1" * 40
PEER_ETH = "0x" + "2" * 40
POLYGON_BRIDGE = "0xa0c68c638235ee32657e8f720a23cec1bfc77c77"
ARBITRUM_BRIDGE = "0x8315177ab297ba92a06054ce80a67ed4dbd7ed3a"
ETHERSCAN_URL = "https://api.etherscan.io/v2/api"


def _prov() -> Provenance:
    return Provenance(
        source_api="etherscan_v2:tokentx", fetched_at=T0, raw_ref="sha256:bridge-test"
    )


def _bridge_bundle(*, evm_chain_id: int = 1) -> CaseBundle:
    return CaseBundle(
        case_id="case-bridge-001",
        chain=Chain.ETHEREUM,
        evm_chain_id=evm_chain_id,
        evm_network="Ethereum Mainnet（以太坊主網）",
        target_address=TARGET_ETH,
        transactions=[
            # Outbound deposit from target to Polygon PoS bridge (2 transactions summed with Decimal)
            EvmTransfer(
                tx_hash="0x" + "a" * 64,
                log_index=0,
                block_time=T0,
                from_addr=TARGET_ETH,
                to_addr=POLYGON_BRIDGE,
                asset_symbol="USDT",
                asset_contract="0xdac17f958d2ee523a2206206994597c13d831ec7",
                decimals=6,
                amount_raw="1250500000",
                amount=Decimal("1250.5"),
                provenance=_prov(),
            ),
            EvmTransfer(
                tx_hash="0x" + "b" * 64,
                log_index=0,
                block_time=T1,
                from_addr=TARGET_ETH,
                to_addr=POLYGON_BRIDGE,
                asset_symbol="USDT",
                asset_contract="0xdac17f958d2ee523a2206206994597c13d831ec7",
                decimals=6,
                amount_raw="749500000",
                amount=Decimal("749.5"),
                provenance=_prov(),
            ),
            # Inbound release from Arbitrum canonical bridge to target
            EvmTransfer(
                tx_hash="0x" + "c" * 64,
                log_index=None,
                block_time=T0,
                from_addr=ARBITRUM_BRIDGE,
                to_addr=TARGET_ETH,
                asset_symbol="ETH",
                asset_contract=None,
                decimals=18,
                amount_raw="3000000000000000000",
                amount=Decimal("3"),
                provenance=_prov(),
            ),
            # Zero-value interaction should be ignored
            EvmTransfer(
                tx_hash="0x" + "d" * 64,
                log_index=None,
                block_time=T0,
                from_addr=TARGET_ETH,
                to_addr=POLYGON_BRIDGE,
                asset_symbol="ETH",
                asset_contract=None,
                decimals=18,
                amount_raw="0",
                amount=Decimal("0"),
                provenance=_prov(),
            ),
        ],
        coverage=Coverage(requested=50, returned=4, complete=True, oldest=T0, newest=T1, notes=[]),
    )


def test_offline_bridge_catalog_and_detection_positive_and_negative() -> None:
    entries = load_evm_bridges()
    assert len(entries) >= 10
    catalog_rows = build_bridge_catalog_rows(entries)
    assert any("Polygon PoS Bridge" in r["跨鏈橋協定"] for r in catalog_rows)

    bundle = _bridge_bundle(evm_chain_id=1)
    forensics = run_forensics_analysis(bundle)
    assert forensics.checked_bridge_count >= 8
    assert len(forensics.bridge_alerts) == 2

    top_alert = forensics.bridge_alerts[0]
    assert top_alert.protocol_name == "Polygon PoS Bridge"
    assert top_alert.direction == "outbound_deposit"
    assert top_alert.peer_chain_id == 137
    assert top_alert.total_amount == Decimal("2000.0")
    assert top_alert.tx_count == 2

    second_alert = forensics.bridge_alerts[1]
    assert second_alert.protocol_name == "Arbitrum One Canonical Bridge"
    assert second_alert.direction == "inbound_release"
    assert second_alert.peer_chain_id == 42161
    assert second_alert.total_amount == Decimal("3")

    ui_rows = build_bridge_alert_rows(forensics.bridge_alerts)
    assert len(ui_rows) == 2
    mot_rows = build_flow_motivation_rows([], forensics)
    assert any("公開跨鏈橋合約互動" in r["觸發特徵"] for r in mot_rows)

    # Negative: different chain_id does not falsely match Ethereum L1 bridge addresses
    other_chain_bundle = _bridge_bundle(evm_chain_id=42161)
    assert detect_bridge_interactions(other_chain_bundle) == ()

    # Negative: Bitcoin bundle returns empty tuple
    btc_bundle = CaseBundle(
        case_id="btc-no-bridge",
        chain=Chain.BITCOIN,
        target_address="bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4",
        transactions=[
            BtcTransaction(
                tx_hash="e" * 64,
                block_time=T0,
                confirmed=True,
                inputs=[
                    BtcLeg(
                        index=0,
                        address="bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4",
                        value_sat=5000,
                    )
                ],
                outputs=[
                    BtcLeg(
                        index=0,
                        address="1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa",
                        value_sat=4900,
                    )
                ],
                provenance=_prov(),
            )
        ],
        coverage=Coverage(requested=20, returned=1, complete=True, oldest=T0, newest=T0, notes=[]),
    )
    assert detect_bridge_interactions(btc_bundle) == ()


def test_ronin_benchmark_detects_ronin_bridge_and_exports_to_evidence_pack(tmp_path: Path) -> None:
    cfg = AppConfig(
        data_sources=DataSourceConfig(),
        llm=LLMConfig(provider="none"),
        rules=RuleConfig(),
        data_dir=tmp_path,
    )
    loaded = load_benchmark_case("ronin_bridge_onset", cfg, skip_pdf=True)
    assert loaded.result.bundle is not None
    forensics = run_forensics_analysis(loaded.result.bundle)
    assert any(b.protocol_name == "Ronin Bridge" for b in forensics.bridge_alerts)

    pkg = build_evidence_package(loaded.result, forensics)
    alerts_csv = pkg.alerts_csv_bytes.decode("utf-8-sig")
    assert "bridge_interaction" in alerts_csv
    assert "Ronin Bridge" in alerts_csv


@responses.activate
def test_multichain_evm_quick_scan_with_sanitization_and_graceful_error(tmp_path: Path) -> None:
    specs = [
        EvmChainSpec(
            chain_id=1,
            key="ethereum",
            display_name="Ethereum Mainnet",
            native_symbol="ETH",
            native_decimals=18,
            free_tier=True,
        ),
        EvmChainSpec(
            chain_id=137,
            key="polygon",
            display_name="Polygon PoS",
            native_symbol="POL",
            native_decimals=18,
            free_tier=True,
        ),
        EvmChainSpec(
            chain_id=42161,
            key="arbitrum",
            display_name="Arbitrum One",
            native_symbol="ETH",
            native_decimals=18,
            free_tier=True,
        ),
        EvmChainSpec(
            chain_id=56,
            key="bsc",
            display_name="BNB Smart Chain",
            native_symbol="BNB",
            native_decimals=18,
            free_tier=False,
        ),
    ]

    # Chain 1: active native + USDT
    responses.add(
        responses.GET,
        ETHERSCAN_URL,
        match=[
            responses.matchers.query_param_matcher(
                {"chainid": "1", "action": "txlist"}, strict_match=False
            )
        ],
        json={
            "status": "1",
            "message": "OK",
            "result": [{"hash": "0x" + "1" * 64, "timeStamp": "1796112000", "value": "100"}],
        },
    )
    responses.add(
        responses.GET,
        ETHERSCAN_URL,
        match=[
            responses.matchers.query_param_matcher(
                {"chainid": "1", "action": "tokentx"}, strict_match=False
            )
        ],
        json={
            "status": "1",
            "message": "OK",
            "result": [{"hash": "0x" + "2" * 64, "timeStamp": "1796115600", "tokenSymbol": "USDT"}],
        },
    )

    # Chain 137: empty
    for act in ("txlist", "tokentx"):
        responses.add(
            responses.GET,
            ETHERSCAN_URL,
            match=[
                responses.matchers.query_param_matcher(
                    {"chainid": "137", "action": act}, strict_match=False
                )
            ],
            json={"status": "0", "message": "No transactions found", "result": []},
        )

    # Chain 42161: hostile token symbol injection -> sanitized!
    responses.add(
        responses.GET,
        ETHERSCAN_URL,
        match=[
            responses.matchers.query_param_matcher(
                {"chainid": "42161", "action": "txlist"}, strict_match=False
            )
        ],
        json={"status": "0", "message": "No transactions found", "result": []},
    )
    responses.add(
        responses.GET,
        ETHERSCAN_URL,
        match=[
            responses.matchers.query_param_matcher(
                {"chainid": "42161", "action": "tokentx"}, strict_match=False
            )
        ],
        json={
            "status": "1",
            "message": "OK",
            "result": [
                {
                    "hash": "0x" + "3" * 64,
                    "timeStamp": "1796119200",
                    "tokenSymbol": "<script>alert(1)</script>",
                }
            ],
        },
    )

    # Chain 56: paid plan error -> captured gracefully in error_note without crashing scan
    for act in ("txlist", "tokentx"):
        responses.add(
            responses.GET,
            ETHERSCAN_URL,
            match=[
                responses.matchers.query_param_matcher(
                    {"chainid": "56", "action": act}, strict_match=False
                )
            ],
            json={
                "status": "0",
                "message": "NOTOK",
                "result": "Free API access is not supported for this chain. Please upgrade your api plan",
            },
        )

    # Negative: missing API key fails fast with ConfigError
    cfg_no_key = AppConfig(
        data_sources=DataSourceConfig(etherscan_rps=100.0),
        llm=LLMConfig(provider="none"),
        rules=RuleConfig(),
        data_dir=tmp_path,
    )
    with pytest.raises(ConfigError):
        scan_evm_multichain_activity(TARGET_ETH, cfg_no_key, chain_specs=specs)

    cfg = AppConfig(
        data_sources=DataSourceConfig(
            etherscan_api_key=SecretStr("dummy-key"),
            etherscan_rps=100.0,
        ),
        llm=LLMConfig(provider="none"),
        rules=RuleConfig(),
        data_dir=tmp_path,
    )
    progress_seen: list[int] = []
    hits = scan_evm_multichain_activity(
        TARGET_ETH,
        cfg,
        chain_specs=specs,
        free_tier_only=False,
        retry_wait_s=0.01,
        on_progress=lambda idx, _tot, spec: progress_seen.append(spec.chain_id),
    )

    assert progress_seen == [1, 137, 42161, 56]
    by_id = {h.chain_id: h for h in hits}
    assert by_id[1].has_activity is True
    assert by_id[1].sample_assets == ("ETH", "USDT")
    assert by_id[1].latest_tx_hash == "0x" + "2" * 64

    assert by_id[137].has_activity is False
    assert by_id[137].error_note == ""

    assert by_id[42161].has_activity is True
    assert by_id[42161].sample_assets == ("<invalid-token-name>",)

    assert by_id[56].has_activity is False
    assert "付費方案" in by_id[56].error_note

    rows = build_multichain_scan_rows(hits, active_chain_id=1)
    assert "目前檢視中" in rows[0]["EVM 公鏈網路"]
    assert "UTC+8" in rows[0]["最近交易時間（UTC+8）"]
    assert "探測受限" in rows[3]["活動快篩結果"]


def test_ui_crosschain_scan_and_one_click_chain_hop(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    from tests.unit.test_ui import _FakeStreamlit

    bundle = _bridge_bundle(evm_chain_id=1)
    result = PipelineResult(
        status="ok",
        bundle=bundle,
        findings=[],
        risk_score=10,
        explanation=None,
        grounding=None,
        graph_html_path=None,
        warnings=[],
    )
    cfg = AppConfig(
        data_sources=DataSourceConfig(etherscan_api_key=SecretStr("dummy-key")),
        llm=LLMConfig(provider="none"),
        rules=RuleConfig(),
        data_dir=tmp_path,
    )

    fake_hits = [
        EvmChainProbeHit(
            chain_id=1,
            chain_key="ethereum",
            display_name="Ethereum Mainnet（以太坊主網）",
            native_symbol="ETH",
            free_tier=True,
            has_activity=True,
            sample_native_count=2,
            sample_token_count=2,
            sample_assets=("ETH", "USDT"),
            latest_tx_utc=T1,
            latest_tx_hash="0x" + "b" * 64,
        ),
        EvmChainProbeHit(
            chain_id=137,
            chain_key="polygon",
            display_name="Polygon PoS（免費層支援）",
            native_symbol="POL",
            free_tier=True,
            has_activity=True,
            sample_native_count=1,
            sample_token_count=3,
            sample_assets=("POL", "USDT"),
            latest_tx_utc=T1,
            latest_tx_hash="0x" + "e" * 64,
        ),
    ]

    def _fake_scan(*args: Any, **kwargs: Any) -> list[EvmChainProbeHit]:
        return fake_hits

    monkeypatch.setattr(ui_app, "load_base_config", lambda: cfg)
    monkeypatch.setattr(ui_app, "scan_evm_multichain_activity", _fake_scan)

    fake_st = _FakeStreamlit(
        address_input=TARGET_ETH,
        etherscan_key_input="dummy-key",
        clicked_buttons={
            "執行同地址多鏈快篩",
            "切換至 Polygon PoS（免費層支援） 深入分析",
        },
    )
    fake_st.session_state["pipeline_result"] = result
    monkeypatch.setattr(ui_app, "st", fake_st)

    ui_app.main()

    all_texts = "\n".join(fake_st.texts)
    assert "跨鏈橋互動提示" in all_texts
    assert "Polygon PoS Bridge" in all_texts
    assert fake_st.session_state.get("pending_investigate_evm_chain_id") == 137
    assert fake_st.session_state.get("pending_investigate_address") == TARGET_ETH
