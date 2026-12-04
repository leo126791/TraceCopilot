"""Tests for OFAC-independent behavioral detection rules and top-level diagnosis summary."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from decimal import Decimal
from pathlib import Path

from tracecopilot.config import load_rule_config
from tracecopilot.detect import run_detectors, run_forensics_analysis
from tracecopilot.domain import CaseBundle, Chain, Coverage, EvmTransfer, Provenance
from tracecopilot.ui.forensic_views import build_behavioral_diagnosis_summary

REPO_ROOT = Path(__file__).resolve().parents[2]
RULES_CFG = load_rule_config(REPO_ROOT / "config" / "rules.toml")
TARGET = "0x1111111111111111111111111111111111111111"
SENDER = "0x2222222222222222222222222222222222222222"
RECIPIENT = "0x3333333333333333333333333333333333333333"
GAS_PROVIDER = "0x4444444444444444444444444444444444444444"
USDT = "0xdac17f958d2ee523a2206206994597c13d831ec7"
ARBITRUM_BRIDGE = "0x8315177ab297ba92a06054ce80a67ed4dbd7ed3a"


def _evm_tx(
    tx_hash: str,
    block_time: datetime,
    from_addr: str,
    to_addr: str,
    amount: str,
    *,
    symbol: str = "USDT",
    contract: str | None = USDT,
    decimals: int = 6,
) -> EvmTransfer:
    raw = str(int(Decimal(amount) * (Decimal(10) ** decimals)))
    return EvmTransfer(
        tx_hash=tx_hash,
        log_index=0 if contract else None,
        block_time=block_time,
        from_addr=from_addr,
        to_addr=to_addr,
        asset_symbol=symbol,
        asset_contract=contract,
        decimals=decimals,
        amount_raw=raw,
        amount=Decimal(amount),
        provenance=Provenance(
            source_api="etherscan_v2:tokentx" if contract else "etherscan_v2:txlist",
            fetched_at=datetime(2026, 12, 4, 0, 0, tzinfo=UTC),
            raw_ref="test:behavioral",
        ),
    )


def _bundle(txs: list[EvmTransfer], *, complete: bool = True) -> CaseBundle:
    times = [tx.block_time for tx in txs]
    return CaseBundle(
        case_id="test-behavioral",
        chain=Chain.ETHEREUM,
        target_address=TARGET,
        transactions=txs,
        coverage=Coverage(
            requested=len(txs),
            returned=len(txs),
            complete=complete,
            oldest=min(times),
            newest=max(times),
            notes=[],
        ),
    )


def test_24h_relay_pass_through_and_diagnosis_summary() -> None:
    t0 = datetime(2026, 11, 1, 10, 0, tzinfo=UTC)
    bundle = _bundle(
        [
            _evm_tx("0x" + "a" * 64, t0, SENDER, TARGET, "1000"),
            _evm_tx("0x" + "b" * 64, t0 + timedelta(hours=6), TARGET, RECIPIENT, "950"),
        ]
    )
    findings, score = run_detectors(bundle, RULES_CFG)
    assert score > 0
    assert any(
        f.pattern == "pass_through" and f.params.get("relay_mode") == "extended_24h_relay"
        for f in findings
    )

    forensics = run_forensics_analysis(bundle)
    severity, headline, bullets = build_behavioral_diagnosis_summary(bundle, findings, forensics)
    assert severity == "warning"
    assert "檢出" in headline
    assert any("24 小時內中繼過水" in b for b in bullets)


def test_dormant_wallet_activation_and_multi_day_sweep() -> None:
    t0 = datetime(2026, 10, 1, 10, 0, tzinfo=UTC)
    t_wake = t0 + timedelta(days=20)
    bundle = _bundle(
        [
            _evm_tx("0x" + "1" * 64, t0, SENDER, TARGET, "50"),
            _evm_tx("0x" + "2" * 64, t_wake, SENDER, TARGET, "2000"),
            _evm_tx("0x" + "3" * 64, t_wake + timedelta(days=2), TARGET, RECIPIENT, "1950"),
        ]
    )
    findings, score = run_detectors(bundle, RULES_CFG)
    assert score >= 50
    assert any(
        f.pattern == "baseline_spike" and f.params.get("spike_mode") == "dormant_activation"
        for f in findings
    )
    assert any(
        f.pattern == "pass_through" and f.params.get("signal_type") == "high_turnover_sweep"
        for f in findings
    )


def test_gas_fee_seeding_and_bridge_interaction_promote_to_findings() -> None:
    t0 = datetime(2026, 11, 10, 8, 0, tzinfo=UTC)
    bundle = _bundle(
        [
            _evm_tx(
                "0x" + "c" * 64,
                t0,
                GAS_PROVIDER,
                TARGET,
                "0.01",
                symbol="ETH",
                contract=None,
                decimals=18,
            ),
            _evm_tx(
                "0x" + "d" * 64,
                t0 + timedelta(minutes=5),
                TARGET,
                ARBITRUM_BRIDGE,
                "1500",
            ),
        ]
    )
    findings, score = run_detectors(bundle, RULES_CFG)
    assert score >= 45
    signals = {f.params.get("signal_type") for f in findings}
    assert "gas_fee_seeding" in signals
    assert "bridge_interaction" in signals


def test_normal_wallet_does_not_false_positive() -> None:
    t0 = datetime(2026, 11, 1, 10, 0, tzinfo=UTC)
    bundle = _bundle(
        [
            _evm_tx("0x" + "e" * 64, t0, SENDER, TARGET, "200"),
            _evm_tx("0x" + "f" * 64, t0 + timedelta(days=5), TARGET, RECIPIENT, "60"),
        ],
        complete=False,
    )
    findings, score = run_detectors(bundle, RULES_CFG)
    assert findings == []
    assert score == 0

    forensics = run_forensics_analysis(bundle)
    severity, headline, bullets = build_behavioral_diagnosis_summary(bundle, findings, forensics)
    assert severity == "info"
    assert "未觸發異常態樣" in headline
    assert any("允許自動分頁抓取全部歷史交易" in b for b in bullets)


def test_upstream_taint_does_not_cycle_back_to_target_address() -> None:
    from tracecopilot.detect import WatchlistEntry, trace_upstream_taint

    t0 = datetime(2026, 11, 1, 10, 0, tzinfo=UTC)
    bundle = _bundle(
        [
            _evm_tx("0x" + "1" * 64, t0, TARGET, SENDER, "100"),
            _evm_tx("0x" + "2" * 64, t0 + timedelta(minutes=10), SENDER, TARGET, "90"),
        ]
    )
    wl = [
        WatchlistEntry(
            chain="ethereum",
            address=TARGET,
            program="DPRK3",
            designation="Test OFAC",
            source_kind="official_ofac",
            published_date="2022-04-14",
            source_url="https://ofac.treasury.gov/",
        )
    ]
    assert trace_upstream_taint(bundle, max_hops=3, watchlist_entries=wl) is None
