"""Unit and boundary tests for all four deterministic suspicious-pattern detectors."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from decimal import Decimal
from pathlib import Path

from tracecopilot.config import RuleConfig, RuleEntry, load_rule_config
from tracecopilot.detect import (
    PassThroughDetector,
    PeelChainDetector,
    RapidAggregationDetector,
    SmurfingDetector,
    run_detectors,
)
from tracecopilot.domain import (
    BtcLeg,
    BtcTransaction,
    CaseBundle,
    Chain,
    Coverage,
    EvmTransfer,
    Provenance,
)

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_RULES = load_rule_config(REPO_ROOT / "config" / "rules.toml")

T0 = datetime(2026, 11, 14, 12, 0, 0, tzinfo=UTC)
TARGET_ETH = "0x" + "1" * 40
TARGET_BTC = "bc1qtarget000"


def _prov(api: str = "etherscan_v2:tokentx") -> Provenance:
    return Provenance(source_api=api, fetched_at=T0, raw_ref="sha256:synthetic")


def _evm_tx(
    idx: int,
    *,
    from_addr: str,
    to_addr: str | None,
    amount: str,
    offset: timedelta,
    symbol: str = "USDT",
    contract: str | None = "0xdac17f958d2ee523a2206206994597c13d831ec7",
    decimals: int = 6,
) -> EvmTransfer:
    dec = Decimal(amount)
    raw = str(int(dec * (Decimal(10) ** decimals)))
    return EvmTransfer(
        tx_hash=f"0x{idx:064x}",
        log_index=idx if contract is not None else None,
        block_time=T0 + offset,
        from_addr=from_addr,
        to_addr=to_addr,
        asset_symbol=symbol,
        asset_contract=contract,
        decimals=decimals,
        amount_raw=raw,
        amount=dec,
        provenance=_prov(),
    )


def _eth_bundle(transfers: list[EvmTransfer], target: str = TARGET_ETH) -> CaseBundle:
    times = [t.block_time for t in transfers]
    return CaseBundle(
        case_id="case-detect-eth",
        chain=Chain.ETHEREUM,
        target_address=target,
        transactions=list(transfers),
        coverage=Coverage(
            requested=50,
            returned=len(transfers),
            complete=True,
            oldest=min(times) if times else None,
            newest=max(times) if times else None,
            notes=[],
        ),
    )


def _btc_bundle(txs: list[BtcTransaction], target: str = TARGET_BTC) -> CaseBundle:
    times = [t.block_time for t in txs if t.block_time is not None]
    return CaseBundle(
        case_id="case-detect-btc",
        chain=Chain.BITCOIN,
        target_address=target,
        transactions=list(txs),
        coverage=Coverage(
            requested=25,
            returned=len(txs),
            complete=True,
            oldest=min(times) if times else None,
            newest=max(times) if times else None,
            notes=[],
        ),
    )


def _addr(n: int) -> str:
    return f"0x{n:040x}"


# ---- 1. Smurfing ----


def test_smurfing_hit_miss_and_exact_boundaries_evm() -> None:
    detector = SmurfingDetector()

    # Exact boundary hit: 4 distinct recipients, exact 60m00s span, exact min amount "10".
    boundary_hit = _eth_bundle(
        [
            _evm_tx(
                1,
                from_addr=TARGET_ETH,
                to_addr=_addr(10),
                amount="10",
                offset=timedelta(minutes=0),
            ),
            _evm_tx(
                2,
                from_addr=TARGET_ETH,
                to_addr=_addr(11),
                amount="10",
                offset=timedelta(minutes=20),
            ),
            _evm_tx(
                3,
                from_addr=TARGET_ETH,
                to_addr=_addr(12),
                amount="10",
                offset=timedelta(minutes=40),
            ),
            _evm_tx(
                4,
                from_addr=TARGET_ETH,
                to_addr=_addr(13),
                amount="10",
                offset=timedelta(minutes=60),
            ),
        ]
    )
    findings = detector.detect(boundary_hit, DEFAULT_RULES)
    assert len(findings) == 1
    assert findings[0].pattern == "smurfing"
    assert findings[0].provisional is True
    assert findings[0].params["unique_recipients"] == 4
    assert findings[0].params["window_seconds"] == 3600
    assert findings[0].params["total_amount"] == "40"

    # Boundary miss (time): 60m01s span -> miss.
    too_slow = _eth_bundle(
        [
            _evm_tx(
                1,
                from_addr=TARGET_ETH,
                to_addr=_addr(10),
                amount="50",
                offset=timedelta(seconds=0),
            ),
            _evm_tx(
                2,
                from_addr=TARGET_ETH,
                to_addr=_addr(11),
                amount="50",
                offset=timedelta(minutes=20),
            ),
            _evm_tx(
                3,
                from_addr=TARGET_ETH,
                to_addr=_addr(12),
                amount="50",
                offset=timedelta(minutes=40),
            ),
            _evm_tx(
                4,
                from_addr=TARGET_ETH,
                to_addr=_addr(13),
                amount="50",
                offset=timedelta(minutes=60, seconds=1),
            ),
        ]
    )
    assert detector.detect(too_slow, DEFAULT_RULES) == []

    # Boundary miss (count & dust amount): 3 recipients or 4th transfer below min_single_amount.
    below_dust = _eth_bundle(
        [
            _evm_tx(
                1,
                from_addr=TARGET_ETH,
                to_addr=_addr(10),
                amount="10",
                offset=timedelta(minutes=0),
            ),
            _evm_tx(
                2,
                from_addr=TARGET_ETH,
                to_addr=_addr(11),
                amount="10",
                offset=timedelta(minutes=5),
            ),
            _evm_tx(
                3,
                from_addr=TARGET_ETH,
                to_addr=_addr(12),
                amount="10",
                offset=timedelta(minutes=10),
            ),
            _evm_tx(
                4,
                from_addr=TARGET_ETH,
                to_addr=_addr(13),
                amount="9.999999",
                offset=timedelta(minutes=15),
            ),
        ]
    )
    assert detector.detect(below_dust, DEFAULT_RULES) == []

    # Clear miss: repeated transfers to only 2 recipients.
    normal = _eth_bundle(
        [
            _evm_tx(
                i,
                from_addr=TARGET_ETH,
                to_addr=_addr(10 + (i % 2)),
                amount="50",
                offset=timedelta(minutes=i),
            )
            for i in range(1, 6)
        ]
    )
    assert detector.detect(normal, DEFAULT_RULES) == []


def test_smurfing_btc_utxo_ignores_self_change_and_unconfirmed() -> None:
    detector = SmurfingDetector()
    txs = [
        BtcTransaction(
            tx_hash=f"{i:064x}",
            confirmed=True,
            block_time=T0 + timedelta(minutes=i * 10),
            inputs=[BtcLeg(index=0, address=TARGET_BTC, value_sat=50_000)],
            outputs=[
                BtcLeg(index=0, address=f"bc1qrecv{i}", value_sat=20_000),
                BtcLeg(index=1, address=TARGET_BTC, value_sat=29_000),  # self-change
            ],
            provenance=_prov("blockstream_esplora:address_txs"),
        )
        for i in range(1, 5)
    ]
    # Add an unconfirmed tx (must be skipped cleanly without crashing).
    txs.append(
        BtcTransaction(
            tx_hash="f" * 64,
            confirmed=False,
            block_time=None,
            inputs=[BtcLeg(index=0, address=TARGET_BTC, value_sat=30_000)],
            outputs=[BtcLeg(index=0, address="bc1qunconf", value_sat=29_000)],
            provenance=_prov("blockstream_esplora:address_txs"),
        )
    )
    findings = detector.detect(_btc_bundle(txs), DEFAULT_RULES)
    assert len(findings) == 1
    assert findings[0].pattern == "smurfing"
    assert findings[0].params["unique_recipients"] == 4
    assert findings[0].params["total_amount"] == "80000"


# ---- 2. Rapid Aggregation ----


def test_rapid_aggregation_hit_miss_and_boundaries_evm_and_btc() -> None:
    detector = RapidAggregationDetector()

    # Exact boundary hit: 4 senders in exactly 60m00s.
    hit_bundle = _eth_bundle(
        [
            _evm_tx(
                1,
                from_addr=_addr(20),
                to_addr=TARGET_ETH,
                amount="10",
                offset=timedelta(minutes=0),
            ),
            _evm_tx(
                2,
                from_addr=_addr(21),
                to_addr=TARGET_ETH,
                amount="20",
                offset=timedelta(minutes=15),
            ),
            _evm_tx(
                3,
                from_addr=_addr(22),
                to_addr=TARGET_ETH,
                amount="30",
                offset=timedelta(minutes=30),
            ),
            _evm_tx(
                4,
                from_addr=_addr(23),
                to_addr=TARGET_ETH,
                amount="40",
                offset=timedelta(minutes=60),
            ),
        ]
    )
    findings = detector.detect(hit_bundle, DEFAULT_RULES)
    assert len(findings) == 1
    assert findings[0].pattern == "rapid_aggregation"
    assert findings[0].params["unique_senders"] == 4
    assert findings[0].params["total_amount"] == "100"

    # Boundary miss: 60m01s span.
    miss_time = _eth_bundle(
        [
            _evm_tx(
                i,
                from_addr=_addr(20 + i),
                to_addr=TARGET_ETH,
                amount="25",
                offset=timedelta(minutes=0 if i == 1 else 60, seconds=1 if i == 4 else 0),
            )
            for i in range(1, 5)
        ]
    )
    assert detector.detect(miss_time, DEFAULT_RULES) == []

    # Boundary miss: only 3 unique senders across 4 txs.
    miss_senders = _eth_bundle(
        [
            _evm_tx(
                1,
                from_addr=_addr(20),
                to_addr=TARGET_ETH,
                amount="25",
                offset=timedelta(minutes=0),
            ),
            _evm_tx(
                2,
                from_addr=_addr(21),
                to_addr=TARGET_ETH,
                amount="25",
                offset=timedelta(minutes=5),
            ),
            _evm_tx(
                3,
                from_addr=_addr(22),
                to_addr=TARGET_ETH,
                amount="25",
                offset=timedelta(minutes=10),
            ),
            _evm_tx(
                4,
                from_addr=_addr(20),
                to_addr=TARGET_ETH,
                amount="25",
                offset=timedelta(minutes=15),
            ),
        ]
    )
    assert detector.detect(miss_senders, DEFAULT_RULES) == []

    # BTC UTXO hit: 4 external senders paying TARGET_BTC within 45 minutes.
    btc_txs = [
        BtcTransaction(
            tx_hash=f"{i:064x}",
            confirmed=True,
            block_time=T0 + timedelta(minutes=i * 10),
            inputs=[BtcLeg(index=0, address=f"bc1qsender{i}", value_sat=25_000)],
            outputs=[BtcLeg(index=0, address=TARGET_BTC, value_sat=20_000)],
            provenance=_prov("blockstream_esplora:address_txs"),
        )
        for i in range(1, 5)
    ]
    btc_findings = detector.detect(_btc_bundle(btc_txs), DEFAULT_RULES)
    assert len(btc_findings) == 1
    assert btc_findings[0].pattern == "rapid_aggregation"
    assert btc_findings[0].params["unique_senders"] == 4


# ---- 3. Pass-Through ----


def test_pass_through_hit_miss_and_boundaries_evm_and_btc() -> None:
    detector = PassThroughDetector()

    # Exact boundary hit: 100 in at t0, 80 out at t0 + 30m00s (ratio 0.80, window 1800s).
    hit_bundle = _eth_bundle(
        [
            _evm_tx(
                1,
                from_addr=_addr(30),
                to_addr=TARGET_ETH,
                amount="100",
                offset=timedelta(minutes=0),
            ),
            _evm_tx(
                2,
                from_addr=TARGET_ETH,
                to_addr=_addr(31),
                amount="80",
                offset=timedelta(minutes=30),
            ),
        ]
    )
    findings = detector.detect(hit_bundle, DEFAULT_RULES)
    assert len(findings) == 1
    assert findings[0].pattern == "pass_through"
    assert findings[0].params["total_in"] == "100"
    assert findings[0].params["total_out"] == "80"
    assert findings[0].params["window_seconds"] == 1800

    # Boundary miss (ratio too low): 79.999999 out (< 0.80).
    miss_ratio_low = _eth_bundle(
        [
            _evm_tx(
                1,
                from_addr=_addr(30),
                to_addr=TARGET_ETH,
                amount="100",
                offset=timedelta(minutes=0),
            ),
            _evm_tx(
                2,
                from_addr=TARGET_ETH,
                to_addr=_addr(31),
                amount="79.999999",
                offset=timedelta(minutes=5),
            ),
        ]
    )
    assert detector.detect(miss_ratio_low, DEFAULT_RULES) == []

    # Boundary miss (ratio too high): 105.000001 out (> 1.05).
    miss_ratio_high = _eth_bundle(
        [
            _evm_tx(
                1,
                from_addr=_addr(30),
                to_addr=TARGET_ETH,
                amount="100",
                offset=timedelta(minutes=0),
            ),
            _evm_tx(
                2,
                from_addr=TARGET_ETH,
                to_addr=_addr(31),
                amount="105.000001",
                offset=timedelta(minutes=5),
            ),
        ]
    )
    assert detector.detect(miss_ratio_high, DEFAULT_RULES) == []

    # Boundary miss (window): 30m01s later.
    miss_time = _eth_bundle(
        [
            _evm_tx(
                1,
                from_addr=_addr(30),
                to_addr=TARGET_ETH,
                amount="500",
                offset=timedelta(minutes=0),
            ),
            _evm_tx(
                2,
                from_addr=TARGET_ETH,
                to_addr=_addr(31),
                amount="490",
                offset=timedelta(minutes=30, seconds=1),
            ),
        ]
    )
    assert detector.detect(miss_time, DEFAULT_RULES) == []

    # Clear miss: outflow happens BEFORE inflow.
    reversed_order = _eth_bundle(
        [
            _evm_tx(
                1,
                from_addr=TARGET_ETH,
                to_addr=_addr(31),
                amount="500",
                offset=timedelta(minutes=0),
            ),
            _evm_tx(
                2,
                from_addr=_addr(30),
                to_addr=TARGET_ETH,
                amount="500",
                offset=timedelta(minutes=5),
            ),
        ]
    )
    assert detector.detect(reversed_order, DEFAULT_RULES) == []

    # BTC UTXO pass-through hit.
    btc_txs = [
        BtcTransaction(
            tx_hash="1" * 64,
            confirmed=True,
            block_time=T0,
            inputs=[BtcLeg(index=0, address="bc1qsrc", value_sat=210_000)],
            outputs=[BtcLeg(index=0, address=TARGET_BTC, value_sat=200_000)],
            provenance=_prov("blockstream_esplora:address_txs"),
        ),
        BtcTransaction(
            tx_hash="2" * 64,
            confirmed=True,
            block_time=T0 + timedelta(minutes=15),
            inputs=[BtcLeg(index=0, address=TARGET_BTC, value_sat=200_000)],
            outputs=[
                BtcLeg(index=0, address="bc1qdest", value_sat=180_000),
                BtcLeg(index=1, address=TARGET_BTC, value_sat=19_000),
            ],
            provenance=_prov("blockstream_esplora:address_txs"),
        ),
    ]
    btc_findings = detector.detect(_btc_bundle(btc_txs), DEFAULT_RULES)
    assert len(btc_findings) == 1
    assert btc_findings[0].pattern == "pass_through"
    assert btc_findings[0].params["total_in"] == "200000"
    assert btc_findings[0].params["total_out"] == "180000"


# ---- 4. Peel Chain ----


def test_peel_chain_hit_miss_and_boundaries_evm_and_btc() -> None:
    detector = PeelChainDetector()

    # Exact boundary hit: 3 hops, exact 60m00s gap, exact 0.50 & 0.99 retention, initial "100".
    hit_bundle = _eth_bundle(
        [
            _evm_tx(
                1, from_addr=TARGET_ETH, to_addr=_addr(41), amount="100", offset=timedelta(hours=0)
            ),
            _evm_tx(
                2, from_addr=_addr(41), to_addr=_addr(42), amount="99", offset=timedelta(hours=1)
            ),
            _evm_tx(
                3, from_addr=_addr(42), to_addr=_addr(43), amount="49.5", offset=timedelta(hours=2)
            ),
        ]
    )
    findings = detector.detect(hit_bundle, DEFAULT_RULES)
    assert len(findings) == 1
    assert findings[0].pattern == "peel_chain"
    assert findings[0].params["hop_count"] == 3
    assert findings[0].params["initial_amount"] == "100"
    assert findings[0].params["final_amount"] == "49.5"

    # Boundary miss (hops): only 2 hops.
    two_hops = _eth_bundle(
        [
            _evm_tx(
                1,
                from_addr=TARGET_ETH,
                to_addr=_addr(41),
                amount="1000",
                offset=timedelta(minutes=0),
            ),
            _evm_tx(
                2,
                from_addr=_addr(41),
                to_addr=_addr(42),
                amount="900",
                offset=timedelta(minutes=10),
            ),
        ]
    )
    assert detector.detect(two_hops, DEFAULT_RULES) == []

    # Boundary miss (retention = 1.00 > 0.99, no peeling).
    no_peel = _eth_bundle(
        [
            _evm_tx(
                1,
                from_addr=TARGET_ETH,
                to_addr=_addr(41),
                amount="1000",
                offset=timedelta(minutes=0),
            ),
            _evm_tx(
                2,
                from_addr=_addr(41),
                to_addr=_addr(42),
                amount="1000",
                offset=timedelta(minutes=10),
            ),
            _evm_tx(
                3,
                from_addr=_addr(42),
                to_addr=_addr(43),
                amount="900",
                offset=timedelta(minutes=20),
            ),
        ]
    )
    assert detector.detect(no_peel, DEFAULT_RULES) == []

    # Boundary miss (hop gap = 60m01s).
    slow_hop = _eth_bundle(
        [
            _evm_tx(
                1,
                from_addr=TARGET_ETH,
                to_addr=_addr(41),
                amount="1000",
                offset=timedelta(minutes=0),
            ),
            _evm_tx(
                2,
                from_addr=_addr(41),
                to_addr=_addr(42),
                amount="900",
                offset=timedelta(minutes=60, seconds=1),
            ),
            _evm_tx(
                3,
                from_addr=_addr(42),
                to_addr=_addr(43),
                amount="810",
                offset=timedelta(minutes=70),
            ),
        ]
    )
    assert detector.detect(slow_hop, DEFAULT_RULES) == []

    # BTC UTXO multi-output peel chain (3 hops).
    btc_peel = [
        BtcTransaction(
            tx_hash="a" * 64,
            confirmed=True,
            block_time=T0,
            inputs=[BtcLeg(index=0, address=TARGET_BTC, value_sat=1_000_000)],
            outputs=[
                BtcLeg(index=0, address="bc1qpeel1", value_sat=100_000),
                BtcLeg(index=1, address="bc1qhop1", value_sat=895_000),
            ],
            provenance=_prov("blockstream_esplora:address_txs"),
        ),
        BtcTransaction(
            tx_hash="b" * 64,
            confirmed=True,
            block_time=T0 + timedelta(minutes=20),
            inputs=[BtcLeg(index=0, address="bc1qhop1", value_sat=895_000)],
            outputs=[
                BtcLeg(index=0, address="bc1qpeel2", value_sat=95_000),
                BtcLeg(index=1, address="bc1qhop2", value_sat=795_000),
            ],
            provenance=_prov("blockstream_esplora:address_txs"),
        ),
        BtcTransaction(
            tx_hash="c" * 64,
            confirmed=True,
            block_time=T0 + timedelta(minutes=40),
            inputs=[BtcLeg(index=0, address="bc1qhop2", value_sat=795_000)],
            outputs=[
                BtcLeg(index=0, address="bc1qpeel3", value_sat=95_000),
                BtcLeg(index=1, address="bc1qhop3", value_sat=695_000),
            ],
            provenance=_prov("blockstream_esplora:address_txs"),
        ),
    ]
    btc_findings = detector.detect(_btc_bundle(btc_peel), DEFAULT_RULES)
    assert len(btc_findings) == 1
    assert btc_findings[0].pattern == "peel_chain"
    assert btc_findings[0].params["hop_count"] == 3


# ---- 5. Engine & Config Control ----


def test_run_detectors_determinism_disable_and_score_capping() -> None:
    # Normal wallet -> 0 findings, score 0.
    normal = _eth_bundle(
        [
            _evm_tx(
                1, from_addr=_addr(50), to_addr=TARGET_ETH, amount="50", offset=timedelta(days=0)
            ),
            _evm_tx(
                2, from_addr=TARGET_ETH, to_addr=_addr(51), amount="20", offset=timedelta(days=2)
            ),
        ]
    )
    findings_norm, score_norm = run_detectors(normal, DEFAULT_RULES)
    assert findings_norm == []
    assert score_norm == 0

    # Disabled rule produces no finding even on hit data.
    hit_smurf = _eth_bundle(
        [
            _evm_tx(
                i,
                from_addr=TARGET_ETH,
                to_addr=_addr(60 + i),
                amount="50",
                offset=timedelta(minutes=i * 5),
            )
            for i in range(1, 5)
        ]
    )
    disabled_cfg = RuleConfig(
        rules={
            "smurfing": RuleEntry(
                enabled=False,
                provisional=True,
                score_weight=30,
                params=dict(DEFAULT_RULES.rules["smurfing"].params),
            )
        }
    )
    assert run_detectors(hit_smurf, disabled_cfg) == ([], 0)

    # Risk score caps at 100 and is strictly deterministic.
    high_weight_cfg = RuleConfig(
        rules={
            "smurfing": RuleEntry(
                enabled=True,
                provisional=True,
                score_weight=150,
                params=dict(DEFAULT_RULES.rules["smurfing"].params),
            )
        }
    )
    res1 = run_detectors(hit_smurf, high_weight_cfg)
    res2 = run_detectors(hit_smurf, high_weight_cfg)
    assert res1 == res2
    assert res1[1] == 100
