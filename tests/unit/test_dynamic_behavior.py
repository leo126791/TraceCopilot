"""Unit, boundary, multi-hop ingest, and UI tests for dynamic behavioral feature detection:
1. Fresh Wallet + High-Value Throughput Radar (``fresh_wallet_throughput``)
2. 30-Day Behavioral Baseline Spike + 2..3 Hop Taint Analysis (``baseline_spike_taint`` / ``baseline_spike``)
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from decimal import Decimal
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

import pytest
import responses
from pydantic import SecretStr

from tests.unit.test_ui import _FakeStreamlit
from tracecopilot.config import (
    AppConfig,
    DataSourceConfig,
    LLMConfig,
    load_rule_config,
)
from tracecopilot.detect import (
    BaselineSpikeTaintDetector,
    FreshWalletThroughputDetector,
    WatchlistEntry,
    compute_asset_baselines,
    resolve_target_first_seen_utc,
    trace_upstream_taint,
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
from tracecopilot.graph import build_transaction_graph
from tracecopilot.ingest import (
    BlockstreamClient,
    enrich_bundle_with_upstream_hops,
    ingest_address,
)
from tracecopilot.pipeline import (
    add_custom_watchlist_addresses,
    analyze_behavioral_radar,
    analyze_case_forensics,
    build_evidence_package,
    run_investigation,
)
from tracecopilot.report import render_report_html
from tracecopilot.ui import (
    COLOR_FLAGGED_NODE,
    build_behavioral_baseline_rows,
    build_node_details_map,
    format_wallet_age_summary,
)
from tracecopilot.ui import (
    app as ui_app,
)

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_RULES = load_rule_config(REPO_ROOT / "config" / "rules.toml")

T_REF = datetime(2026, 11, 20, 12, 0, 0, tzinfo=UTC)
TARGET_ETH = "0x" + "1" * 40
HOP1_ETH = "0x" + "2" * 40
HOP2_ETH = "0x" + "3" * 40
CLEAN_PEER_ETH = "0x" + "4" * 40
# Public OFAC Tornado Cash router entry present in config/ofac_sdn.toml
OFAC_TORNADO_ETH = "0x8589427373d6d84e98730d7795d8f6f8731fda16"

BTC_TARGET = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"
BTC_HOP1 = "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa"
BTC_HOP2 = "3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy"
BTC_TAPROOT = "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0"

ETH_URL = "https://api.etherscan.io/v2/api"
BTC_URL = "https://blockstream.info/api"


def _prov(api: str = "etherscan_v2:tokentx") -> Provenance:
    return Provenance(source_api=api, fetched_at=T_REF, raw_ref="sha256:dynamic-test")


def _evm_tx(
    idx: int,
    *,
    from_addr: str,
    to_addr: str | None,
    amount: str,
    block_time: datetime,
    symbol: str = "USDT",
    contract: str | None = "0xdac17f958d2ee523a2206206994597c13d831ec7",
    decimals: int = 6,
) -> EvmTransfer:
    dec = Decimal(amount)
    raw = str(int(dec * (Decimal(10) ** decimals)))
    return EvmTransfer(
        tx_hash=f"0x{idx:064x}",
        log_index=idx if contract is not None else None,
        block_time=block_time,
        from_addr=from_addr,
        to_addr=to_addr,
        asset_symbol=symbol,
        asset_contract=contract,
        decimals=decimals,
        amount_raw=raw,
        amount=dec,
        provenance=_prov("etherscan_v2:tokentx" if contract else "etherscan_v2:txlist"),
    )


def _eth_bundle(
    transfers: list[EvmTransfer],
    *,
    target: str = TARGET_ETH,
    complete: bool = True,
    first_seen_utc: datetime | None = None,
) -> CaseBundle:
    times = [t.block_time for t in transfers]
    oldest = min(times) if times else None
    newest = max(times) if times else None
    effective_first = (
        first_seen_utc if first_seen_utc is not None else (oldest if complete else None)
    )
    return CaseBundle(
        case_id="case-dyn-eth",
        chain=Chain.ETHEREUM,
        target_address=target,
        transactions=list(transfers),
        coverage=Coverage(
            requested=50,
            returned=len(transfers),
            complete=complete,
            oldest=oldest,
            newest=newest,
            first_seen_utc=effective_first,
            notes=[],
        ),
    )


def _btc_bundle(
    txs: list[BtcTransaction],
    *,
    target: str = BTC_TARGET,
    complete: bool = True,
    first_seen_utc: datetime | None = None,
) -> CaseBundle:
    times = [t.block_time for t in txs if t.block_time is not None]
    oldest = min(times) if times else None
    newest = max(times) if times else None
    effective_first = (
        first_seen_utc if first_seen_utc is not None else (oldest if complete else None)
    )
    return CaseBundle(
        case_id="case-dyn-btc",
        chain=Chain.BITCOIN,
        target_address=target,
        transactions=list(txs),
        coverage=Coverage(
            requested=25,
            returned=len(txs),
            complete=complete,
            oldest=oldest,
            newest=newest,
            first_seen_utc=effective_first,
            notes=[],
        ),
    )


def _ds_cfg() -> DataSourceConfig:
    return DataSourceConfig(
        etherscan_api_key=SecretStr("dummy-eth-val"),
        etherscan_base_url=ETH_URL,
        etherscan_chain_id=1,
        etherscan_rps=100.0,
        blockstream_base_url=BTC_URL,
        blockstream_rps=100.0,
        http_timeout_s=5.0,
        http_max_retries=1,
    )


# ---- Feature 1: Fresh Wallet + High-Value Throughput Radar ----


def test_fresh_wallet_throughput_evm_stablecoin_and_eth_boundaries() -> None:
    detector = FreshWalletThroughputDetector()

    # 1. Exact boundary HIT: age == 24h00m00s (86,400s) and stablecoin throughput == 10,000 USDT.
    exact_hit = _eth_bundle(
        [
            _evm_tx(
                1,
                from_addr=CLEAN_PEER_ETH,
                to_addr=TARGET_ETH,
                amount="6000",
                block_time=T_REF - timedelta(hours=24),
            ),
            _evm_tx(
                2,
                from_addr=TARGET_ETH,
                to_addr=HOP1_ETH,
                amount="4000",
                block_time=T_REF,
            ),
        ]
    )
    findings = detector.detect(exact_hit, DEFAULT_RULES)
    assert len(findings) == 1
    f = findings[0]
    assert f.pattern == "fresh_wallet_throughput"
    assert f.score_contribution == 45
    assert f.provisional is True
    assert f.params["wallet_age_seconds"] == 86400
    assert f.params["throughput_amount"] == "10000"
    assert f.params["asset_group"] == "USDT"
    assert set(f.addresses) == {TARGET_ETH, CLEAN_PEER_ETH, HOP1_ETH}

    # 2. Boundary MISS (age == 24h00m01s -> 86,401s).
    age_miss = _eth_bundle(
        [
            _evm_tx(
                1,
                from_addr=CLEAN_PEER_ETH,
                to_addr=TARGET_ETH,
                amount="15000",
                block_time=T_REF - timedelta(hours=24, seconds=1),
            ),
            _evm_tx(
                2,
                from_addr=TARGET_ETH,
                to_addr=HOP1_ETH,
                amount="15000",
                block_time=T_REF,
            ),
        ]
    )
    assert detector.detect(age_miss, DEFAULT_RULES) == []

    # 3. Boundary MISS (volume == 9,999.99 USDT < 10,000).
    vol_miss = _eth_bundle(
        [
            _evm_tx(
                1,
                from_addr=CLEAN_PEER_ETH,
                to_addr=TARGET_ETH,
                amount="9999.99",
                block_time=T_REF - timedelta(hours=1),
            ),
        ]
    )
    assert detector.detect(vol_miss, DEFAULT_RULES) == []

    # 4. Native ETH fresh wallet HIT (>= 5 ETH) vs MISS (4.99 ETH).
    eth_hit = _eth_bundle(
        [
            _evm_tx(
                10,
                from_addr=CLEAN_PEER_ETH,
                to_addr=TARGET_ETH,
                amount="5",
                block_time=T_REF - timedelta(hours=2),
                symbol="ETH",
                contract=None,
                decimals=18,
            ),
        ]
    )
    eth_findings = detector.detect(eth_hit, DEFAULT_RULES)
    assert len(eth_findings) == 1
    assert eth_findings[0].params["asset_group"] == "ETH"
    assert eth_findings[0].params["throughput_amount"] == "5"

    eth_miss = _eth_bundle(
        [
            _evm_tx(
                11,
                from_addr=CLEAN_PEER_ETH,
                to_addr=TARGET_ETH,
                amount="4.99",
                block_time=T_REF - timedelta(hours=2),
                symbol="ETH",
                contract=None,
                decimals=18,
            ),
        ]
    )
    assert detector.detect(eth_miss, DEFAULT_RULES) == []


def test_fresh_wallet_anti_false_positive_on_incomplete_coverage_and_btc_self_change() -> None:
    detector = FreshWalletThroughputDetector()

    txs = [
        _evm_tx(
            1,
            from_addr=CLEAN_PEER_ETH,
            to_addr=TARGET_ETH,
            amount="50000",
            block_time=T_REF - timedelta(minutes=30),
        ),
        _evm_tx(
            2,
            from_addr=TARGET_ETH,
            to_addr=HOP1_ETH,
            amount="50000",
            block_time=T_REF,
        ),
    ]

    # Truncated bundle WITHOUT verified first_seen_utc must NOT guess wallet is fresh!
    unverified_trunc = _eth_bundle(txs, complete=False, first_seen_utc=None)
    assert resolve_target_first_seen_utc(unverified_trunc) == (None, None)
    assert detector.detect(unverified_trunc, DEFAULT_RULES) == []

    # Truncated bundle WITH verified first_seen_utc 60 days ago -> old hub, NOT fresh!
    old_hub = _eth_bundle(txs, complete=False, first_seen_utc=T_REF - timedelta(days=60))
    assert detector.detect(old_hub, DEFAULT_RULES) == []

    # Truncated bundle WITH verified first_seen_utc 3 hours ago -> genuinely fresh high-freq burner!
    verified_fresh = _eth_bundle(txs, complete=False, first_seen_utc=T_REF - timedelta(hours=3))
    hit = detector.detect(verified_fresh, DEFAULT_RULES)
    assert len(hit) == 1
    assert hit[0].params["wallet_age_seconds"] == 3 * 3600

    # Bitcoin self-change guard: receives 6,000,000 sat, then spends only 100,000 sat external +
    # 5,890,000 sat change back to itself -> net touch is 6,000,000 + 110,000 = 6,110,000 (< 10M) -> MISS!
    btc_small_spend = _btc_bundle(
        [
            BtcTransaction(
                tx_hash="a" * 64,
                confirmed=True,
                block_time=T_REF - timedelta(hours=2),
                inputs=[BtcLeg(index=0, address=BTC_HOP1, value_sat=6_000_000)],
                outputs=[BtcLeg(index=0, address=BTC_TARGET, value_sat=6_000_000)],
                provenance=_prov("blockstream_esplora:address_txs"),
            ),
            BtcTransaction(
                tx_hash="b" * 64,
                confirmed=True,
                block_time=T_REF - timedelta(hours=1),
                inputs=[BtcLeg(index=0, address=BTC_TARGET, value_sat=6_000_000)],
                outputs=[
                    BtcLeg(index=0, address=BTC_HOP2, value_sat=100_000),
                    BtcLeg(index=1, address=BTC_TARGET, value_sat=5_890_000),
                ],
                provenance=_prov("blockstream_esplora:address_txs"),
            ),
        ]
    )
    assert detector.detect(btc_small_spend, DEFAULT_RULES) == []

    # Bitcoin genuine large spend: receives 6,000,000 sat, sweeps 5,990,000 sat external ->
    # net touch is 6,000,000 + 6,000,000 = 12,000,000 (>= 10M) -> HIT!
    btc_large_sweep = _btc_bundle(
        [
            BtcTransaction(
                tx_hash="c" * 64,
                confirmed=True,
                block_time=T_REF - timedelta(hours=3),
                inputs=[BtcLeg(index=0, address=BTC_HOP1, value_sat=6_000_000)],
                outputs=[BtcLeg(index=0, address=BTC_TARGET, value_sat=6_000_000)],
                provenance=_prov("blockstream_esplora:address_txs"),
            ),
            BtcTransaction(
                tx_hash="d" * 64,
                confirmed=True,
                block_time=T_REF,
                inputs=[BtcLeg(index=0, address=BTC_TARGET, value_sat=6_000_000)],
                outputs=[BtcLeg(index=0, address=BTC_HOP2, value_sat=5_990_000)],
                provenance=_prov("blockstream_esplora:address_txs"),
            ),
        ]
    )
    btc_hit = detector.detect(btc_large_sweep, DEFAULT_RULES)
    assert len(btc_hit) == 1
    assert btc_hit[0].params["asset_group"] == "BTC_SAT"
    assert btc_hit[0].params["throughput_amount"] == "12000000"


# ---- Feature 2: 30-Day Baseline Spike + Multi-Hop Taint Analysis ----


def test_baseline_spike_taint_3hop_ofac_and_pure_spike_boundaries() -> None:
    detector = BaselineSpikeTaintDetector()

    base_txs = [
        _evm_tx(
            1,
            from_addr=CLEAN_PEER_ETH,
            to_addr=TARGET_ETH,
            amount="100",
            block_time=T_REF - timedelta(days=20),
        ),
        _evm_tx(
            2,
            from_addr=TARGET_ETH,
            to_addr=CLEAN_PEER_ETH,
            amount="100",
            block_time=T_REF - timedelta(days=12),
        ),
        _evm_tx(
            3,
            from_addr=CLEAN_PEER_ETH,
            to_addr=TARGET_ETH,
            amount="100",
            block_time=T_REF - timedelta(days=5),
        ),
    ]

    # 3-Hop upstream taint chain: OFAC Tornado Cash -> HOP2_ETH -> HOP1_ETH -> TARGET_ETH (1,200 USDT = 12.00x)
    taint_txs = [
        *base_txs,
        _evm_tx(
            10,
            from_addr=OFAC_TORNADO_ETH,
            to_addr=HOP2_ETH,
            amount="1250",
            block_time=T_REF - timedelta(hours=3),
        ),
        _evm_tx(
            11,
            from_addr=HOP2_ETH,
            to_addr=HOP1_ETH,
            amount="1220",
            block_time=T_REF - timedelta(hours=2),
        ),
        _evm_tx(
            12,
            from_addr=HOP1_ETH,
            to_addr=TARGET_ETH,
            amount="1200",
            block_time=T_REF,
        ),
    ]
    tainted_bundle = _eth_bundle(taint_txs)
    findings = detector.detect(tainted_bundle, DEFAULT_RULES)
    assert len(findings) == 1
    f_taint = findings[0]
    assert f_taint.pattern == "baseline_spike_taint"
    assert f_taint.score_contribution == 55
    assert f_taint.params["baseline_tx_count"] == 3
    assert f_taint.params["baseline_avg_amount"] == "100"
    assert f_taint.params["spike_amount"] == "1200"
    assert f_taint.params["spike_ratio"] == "12"
    assert f_taint.params["taint_hops"] == 3
    assert f_taint.params["taint_source_address"] == OFAC_TORNADO_ETH
    assert "OFAC SDN" in str(f_taint.params["taint_source_label"])
    # Full 3-hop path must be in addresses & tx_hashes so graph marks the whole trail RED!
    assert list(f_taint.addresses[:4]) == [OFAC_TORNADO_ETH, HOP2_ETH, HOP1_ETH, TARGET_ETH]
    assert len(f_taint.tx_hashes) == 3

    # Verify graph & UI node coloring mark tainted upstream path RED (#dc2626)!
    nx_graph, _meta = build_transaction_graph(tainted_bundle, findings)
    assert nx_graph.nodes[OFAC_TORNADO_ETH]["color"] == COLOR_FLAGGED_NODE
    assert nx_graph.nodes[HOP2_ETH]["color"] == COLOR_FLAGGED_NODE
    assert nx_graph.nodes[HOP1_ETH]["color"] == COLOR_FLAGGED_NODE
    details = build_node_details_map(tainted_bundle, findings)
    assert details[OFAC_TORNADO_ETH].color == COLOR_FLAGGED_NODE
    assert details[HOP2_ETH].is_flagged is True

    # Chronological guard: if OFAC -> HOP1 happened AFTER HOP1 -> TARGET, it did NOT fund the spike!
    out_of_order_bundle = _eth_bundle(
        [
            *base_txs,
            _evm_tx(
                20,
                from_addr=HOP1_ETH,
                to_addr=TARGET_ETH,
                amount="1000",  # exact 10.00x boundary!
                block_time=T_REF - timedelta(hours=2),
            ),
            _evm_tx(
                21,
                from_addr=OFAC_TORNADO_ETH,
                to_addr=HOP1_ETH,
                amount="1000",
                block_time=T_REF,  # happened 2h AFTER HOP1 paid TARGET!
            ),
        ]
    )
    assert trace_upstream_taint(out_of_order_bundle, max_hops=3) is None
    pure_spike_findings = detector.detect(out_of_order_bundle, DEFAULT_RULES)
    assert len(pure_spike_findings) == 1
    assert pure_spike_findings[0].pattern == "baseline_spike"
    assert pure_spike_findings[0].score_contribution == 25
    assert pure_spike_findings[0].params["spike_ratio"] == "10"

    # Boundary MISS: 9.99x (999 vs 100 avg) -> no finding!
    miss_999 = _eth_bundle(
        [
            *base_txs,
            _evm_tx(
                30,
                from_addr=HOP1_ETH,
                to_addr=TARGET_ETH,
                amount="999",
                block_time=T_REF,
            ),
        ]
    )
    assert detector.detect(miss_999, DEFAULT_RULES) == []

    # Boundary MISS: fewer than 3 historical baseline txs (only 2 prior txs).
    miss_few_base = _eth_bundle(
        [
            *base_txs[:2],
            _evm_tx(
                31,
                from_addr=OFAC_TORNADO_ETH,
                to_addr=TARGET_ETH,
                amount="5000",
                block_time=T_REF,
            ),
        ]
    )
    assert detector.detect(miss_few_base, DEFAULT_RULES) == []


def test_btc_coinjoin_upstream_taint_and_custom_watchlist_taint() -> None:
    # 3 historical BTC txs averaging 100,000 sat + recent 1,500,000 sat (15x) funded via 2-hop CoinJoin!
    btc_txs = [
        BtcTransaction(
            tx_hash=f"{idx:064x}",
            confirmed=True,
            block_time=T_REF - timedelta(days=20 - idx * 5),
            inputs=[BtcLeg(index=0, address=BTC_HOP2, value_sat=100_000)],
            outputs=[BtcLeg(index=0, address=BTC_TARGET, value_sat=100_000)],
            provenance=_prov("blockstream_esplora:address_txs"),
        )
        for idx in range(1, 4)
    ]
    # Suspected CoinJoin tx (3 distinct inputs, 3 equal 1,500,000 sat outputs) funding BTC_HOP1
    coinjoin_tx = BtcTransaction(
        tx_hash="e" * 64,
        confirmed=True,
        block_time=T_REF - timedelta(hours=2),
        inputs=[
            BtcLeg(index=0, address="bc1qcjin1", value_sat=1_510_000),
            BtcLeg(index=1, address="bc1qcjin2", value_sat=1_510_000),
            BtcLeg(index=2, address="bc1qcjin3", value_sat=1_510_000),
        ],
        outputs=[
            BtcLeg(index=0, address=BTC_HOP1, value_sat=1_500_000),
            BtcLeg(index=1, address="bc1qcjout2", value_sat=1_500_000),
            BtcLeg(index=2, address="bc1qcjout3", value_sat=1_500_000),
        ],
        provenance=_prov("blockstream_esplora:address_txs"),
    )
    hop1_to_target = BtcTransaction(
        tx_hash="f" * 64,
        confirmed=True,
        block_time=T_REF,
        inputs=[BtcLeg(index=0, address=BTC_HOP1, value_sat=1_500_000)],
        outputs=[BtcLeg(index=0, address=BTC_TARGET, value_sat=1_500_000)],
        provenance=_prov("blockstream_esplora:address_txs"),
    )
    btc_bundle = _btc_bundle([*btc_txs, coinjoin_tx, hop1_to_target])

    detector = BaselineSpikeTaintDetector()
    findings = detector.detect(btc_bundle, DEFAULT_RULES)
    assert len(findings) == 1
    assert findings[0].pattern == "baseline_spike_taint"
    assert findings[0].params["taint_hops"] == 2
    assert "CoinJoin" in str(findings[0].params["taint_source_label"])

    # Custom local watchlist taint on Ethereum
    custom_wl = [
        WatchlistEntry(
            address=HOP2_ETH,
            chain="ethereum",
            source_kind="local_custom",
            program="ANALYST-HIGH-RISK",
            designation="本機人工標記高風險觀察來源",
            source_url="local://data/custom_watchlist.json",
            published_date="2026-11-20",
        )
    ]
    det_custom = BaselineSpikeTaintDetector(watchlist_entries=custom_wl)
    eth_custom_bundle = _eth_bundle(
        [
            _evm_tx(
                1,
                from_addr=CLEAN_PEER_ETH,
                to_addr=TARGET_ETH,
                amount="60",
                block_time=T_REF - timedelta(days=15),
            ),
            _evm_tx(
                2,
                from_addr=CLEAN_PEER_ETH,
                to_addr=TARGET_ETH,
                amount="60",
                block_time=T_REF - timedelta(days=10),
            ),
            _evm_tx(
                3,
                from_addr=CLEAN_PEER_ETH,
                to_addr=TARGET_ETH,
                amount="60",
                block_time=T_REF - timedelta(days=4),
            ),
            _evm_tx(
                4,
                from_addr=HOP2_ETH,
                to_addr=HOP1_ETH,
                amount="900",
                block_time=T_REF - timedelta(hours=2),
            ),
            _evm_tx(5, from_addr=HOP1_ETH, to_addr=TARGET_ETH, amount="900", block_time=T_REF),
        ]
    )
    c_findings = det_custom.detect(eth_custom_bundle, DEFAULT_RULES)
    assert len(c_findings) == 1
    assert c_findings[0].pattern == "baseline_spike_taint"
    assert c_findings[0].params["taint_hops"] == 2
    assert "本機觀察清單" in str(c_findings[0].params["taint_source_label"])

    metrics = compute_asset_baselines(eth_custom_bundle)
    assert len(metrics) == 1
    assert metrics[0].spike_ratio == Decimal("15.00")


# ---- Ingest: Etherscan first_seen_utc & Bounded 2..3 Hop Upstream Enrichment ----


@responses.activate
def test_etherscan_lookup_first_seen_and_multihop_upstream_enrichment(tmp_path: Path) -> None:
    cfg = _ds_cfg()
    t_old_epoch = str(int((T_REF - timedelta(days=90)).timestamp()))
    t_now_epoch = str(int(T_REF.timestamp()))
    t_h1_epoch = str(int((T_REF - timedelta(hours=1)).timestamp()))
    t_h2_epoch = str(int((T_REF - timedelta(hours=2)).timestamp()))

    def _eth_callback(request: Any) -> tuple[int, dict[str, str], str]:
        import json

        q = {k: v[0] for k, v in parse_qs(urlparse(str(request.url)).query).items()}
        addr = q.get("address", "").lower()
        action = q.get("action", "")
        sort_dir = q.get("sort", "desc")

        if sort_dir == "asc":
            if action == "txlist" and addr == TARGET_ETH:
                return (
                    200,
                    {"Content-Type": "application/json"},
                    json.dumps(
                        {
                            "status": "1",
                            "message": "OK",
                            "result": [
                                {
                                    "hash": "0x" + "9" * 64,
                                    "from": CLEAN_PEER_ETH,
                                    "to": TARGET_ETH,
                                    "value": "1000000000000000000",
                                    "timeStamp": t_old_epoch,
                                }
                            ],
                        }
                    ),
                )
            return (
                200,
                {"Content-Type": "application/json"},
                json.dumps({"status": "0", "message": "No transactions found", "result": []}),
            )

        # sort == "desc"
        if addr == TARGET_ETH and action == "tokentx":
            # Return 2 items when limit=2 -> triggers complete=False!
            return (
                200,
                {"Content-Type": "application/json"},
                json.dumps(
                    {
                        "status": "1",
                        "message": "OK",
                        "result": [
                            {
                                "hash": "0x" + "a" * 64,
                                "logIndex": "0",
                                "from": HOP1_ETH,
                                "to": TARGET_ETH,
                                "value": "2000000000",
                                "tokenDecimal": "6",
                                "tokenSymbol": "USDT",
                                "contractAddress": "0xdac17f958d2ee523a2206206994597c13d831ec7",
                                "timeStamp": t_now_epoch,
                            },
                            {
                                "hash": "0x" + "b" * 64,
                                "logIndex": "1",
                                "from": CLEAN_PEER_ETH,
                                "to": TARGET_ETH,
                                "value": "100000000",
                                "tokenDecimal": "6",
                                "tokenSymbol": "USDT",
                                "contractAddress": "0xdac17f958d2ee523a2206206994597c13d831ec7",
                                "timeStamp": t_h1_epoch,
                            },
                        ],
                    }
                ),
            )
        if addr == HOP1_ETH and action == "tokentx":
            return (
                200,
                {"Content-Type": "application/json"},
                json.dumps(
                    {
                        "status": "1",
                        "message": "OK",
                        "result": [
                            {
                                "hash": "0x" + "c" * 64,
                                "logIndex": "0",
                                "from": OFAC_TORNADO_ETH,
                                "to": HOP1_ETH,
                                "value": "2000000000",
                                "tokenDecimal": "6",
                                "tokenSymbol": "USDT",
                                "contractAddress": "0xdac17f958d2ee523a2206206994597c13d831ec7",
                                "timeStamp": t_h2_epoch,
                            },
                            # Outbound tx from HOP1 to someone else (should not be added as upstream funding of HOP1)
                            {
                                "hash": "0x" + "d" * 64,
                                "logIndex": "0",
                                "from": HOP1_ETH,
                                "to": HOP2_ETH,
                                "value": "5000000",
                                "tokenDecimal": "6",
                                "tokenSymbol": "USDT",
                                "contractAddress": "0xdac17f958d2ee523a2206206994597c13d831ec7",
                                "timeStamp": t_now_epoch,
                            },
                        ],
                    }
                ),
            )
        if addr == CLEAN_PEER_ETH and action == "txlist":
            # Simulate partial upstream error on secondary sender -> gracefully skipped!
            return (
                200,
                {"Content-Type": "application/json"},
                json.dumps({"status": "0", "message": "NOTOK", "result": "Max rate limit reached"}),
            )
        return (
            200,
            {"Content-Type": "application/json"},
            json.dumps({"status": "0", "message": "No transactions found", "result": []}),
        )

    responses.add_callback(responses.GET, ETH_URL, callback=_eth_callback)

    bundle = ingest_address(
        Chain.ETHEREUM,
        TARGET_ETH,
        cfg,
        data_dir=tmp_path,
        limit=2,
        retry_wait_s=0.0,
        lookup_first_seen=True,
        upstream_hops=2,
    )
    assert bundle.coverage.complete is False
    # True first_seen_utc was resolved from sort=asc (90 days ago)!
    assert bundle.coverage.first_seen_utc == datetime.fromtimestamp(int(t_old_epoch), tz=UTC)
    assert any("first_seen_utc=" in n for n in bundle.coverage.notes)
    assert any("upstream taint trace:" in n for n in bundle.coverage.notes)
    assert any("skipped due to API limit/error" in n for n in bundle.coverage.notes)

    # Upstream Hop-2 funding from OFAC Tornado Cash -> HOP1_ETH was merged!
    tx_hashes = {t.tx_hash for t in bundle.transactions}
    assert "0x" + "c" * 64 in tx_hashes
    assert "0x" + "d" * 64 not in tx_hashes
    taint = trace_upstream_taint(bundle, max_hops=2)
    assert taint is not None
    assert taint.hop_count == 2
    assert taint.source_address == OFAC_TORNADO_ETH


@responses.activate
def test_blockstream_first_seen_and_btc_upstream_enrichment(tmp_path: Path) -> None:
    cfg = _ds_cfg()
    t1 = int((T_REF - timedelta(hours=1)).timestamp())
    t2 = int((T_REF - timedelta(hours=2)).timestamp())

    responses.add(
        responses.GET,
        f"{BTC_URL}/address/{BTC_TARGET}/txs",
        json=[
            {
                "txid": "1" * 64,
                "status": {"confirmed": True, "block_time": t1},
                "vin": [{"prevout": {"scriptpubkey_address": BTC_HOP1, "value": 800_000}}],
                "vout": [{"scriptpubkey_address": BTC_TARGET, "value": 800_000}],
            }
        ],
        status=200,
    )
    responses.add(
        responses.GET,
        f"{BTC_URL}/address/{BTC_HOP1}/txs",
        json=[
            {
                "txid": "2" * 64,
                "status": {"confirmed": True, "block_time": t2},
                "vin": [{"prevout": {"scriptpubkey_address": BTC_TAPROOT, "value": 810_000}}],
                "vout": [{"scriptpubkey_address": BTC_HOP1, "value": 800_000}],
            }
        ],
        status=200,
    )

    client = BlockstreamClient(cfg, data_dir=tmp_path, retry_wait_s=0.0)
    base_bundle = client.fetch_case(BTC_TARGET, limit=10)
    assert base_bundle.coverage.complete is True
    assert base_bundle.coverage.first_seen_utc == datetime.fromtimestamp(t1, tz=UTC)

    enriched = enrich_bundle_with_upstream_hops(
        base_bundle,
        cfg,
        data_dir=tmp_path,
        upstream_hops=2,
        retry_wait_s=0.0,
    )
    assert len(enriched.transactions) == 2
    assert {t.tx_hash for t in enriched.transactions} == {"1" * 64, "2" * 64}


# ---- End-to-End Pipeline, Report HTML, Evidence Pack & Streamlit UI ----


@responses.activate
def test_pipeline_report_and_ui_dynamic_behavioral_red_alerts(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Seed local custom watchlist with HOP1_ETH so run_investigation wires custom watchlist into detectors!
    add_custom_watchlist_addresses(
        tmp_path,
        chain=Chain.ETHEREUM,
        raw_addresses_text=HOP1_ETH,
        program="LOCAL-MIXER-WATCH",
        designation="本機測試高風險混幣關聯地址",
    )

    t_now = int(T_REF.timestamp())
    t_b1 = int((T_REF - timedelta(days=18)).timestamp())
    t_b2 = int((T_REF - timedelta(days=11)).timestamp())
    t_b3 = int((T_REF - timedelta(days=4)).timestamp())

    responses.add(
        responses.GET,
        ETH_URL,
        json={"status": "0", "message": "No transactions found", "result": []},
        status=200,
    )
    # Clear and register callback for txlist/tokentx
    responses.reset()

    def _pipe_eth_cb(request: Any) -> tuple[int, dict[str, str], str]:
        import json

        q = {k: v[0] for k, v in parse_qs(urlparse(str(request.url)).query).items()}
        if q.get("action") == "tokentx" and q.get("address", "").lower() == TARGET_ETH:
            return (
                200,
                {"Content-Type": "application/json"},
                json.dumps(
                    {
                        "status": "1",
                        "message": "OK",
                        "result": [
                            {
                                "hash": "0x" + "1" * 64,
                                "logIndex": "0",
                                "from": HOP1_ETH,
                                "to": TARGET_ETH,
                                "value": "1500000000",  # 1,500 USDT (15x of 100 avg)
                                "tokenDecimal": "6",
                                "tokenSymbol": "USDT",
                                "contractAddress": "0xdac17f958d2ee523a2206206994597c13d831ec7",
                                "timeStamp": str(t_now),
                            },
                            {
                                "hash": "0x" + "2" * 64,
                                "logIndex": "0",
                                "from": CLEAN_PEER_ETH,
                                "to": TARGET_ETH,
                                "value": "100000000",
                                "tokenDecimal": "6",
                                "tokenSymbol": "USDT",
                                "contractAddress": "0xdac17f958d2ee523a2206206994597c13d831ec7",
                                "timeStamp": str(t_b3),
                            },
                            {
                                "hash": "0x" + "3" * 64,
                                "logIndex": "0",
                                "from": CLEAN_PEER_ETH,
                                "to": TARGET_ETH,
                                "value": "100000000",
                                "tokenDecimal": "6",
                                "tokenSymbol": "USDT",
                                "contractAddress": "0xdac17f958d2ee523a2206206994597c13d831ec7",
                                "timeStamp": str(t_b2),
                            },
                            {
                                "hash": "0x" + "4" * 64,
                                "logIndex": "0",
                                "from": CLEAN_PEER_ETH,
                                "to": TARGET_ETH,
                                "value": "100000000",
                                "tokenDecimal": "6",
                                "tokenSymbol": "USDT",
                                "contractAddress": "0xdac17f958d2ee523a2206206994597c13d831ec7",
                                "timeStamp": str(t_b1),
                            },
                        ],
                    }
                ),
            )
        return (
            200,
            {"Content-Type": "application/json"},
            json.dumps({"status": "0", "message": "No transactions found", "result": []}),
        )

    responses.add_callback(responses.GET, ETH_URL, callback=_pipe_eth_cb)

    app_cfg = AppConfig(
        data_sources=_ds_cfg(),
        llm=LLMConfig(provider="none"),
        rules=DEFAULT_RULES,
        data_dir=tmp_path,
    )
    res = run_investigation(
        Chain.ETHEREUM,
        TARGET_ETH,
        app_cfg,
        limit=50,
        pdf_exporter=lambda **kw: kw["output_path"],
        retry_wait_s=0.0,
        lookup_first_seen=True,
        upstream_hops=1,
    )
    assert any(f.pattern == "baseline_spike_taint" for f in res.findings)
    assert (res.risk_score or 0) >= 55
    assert res.bundle is not None

    # Also add a fresh_wallet_throughput finding to exercise all dynamic banners in UI & Report HTML
    fresh_finding = FreshWalletThroughputDetector().detect(
        _eth_bundle(
            [
                _evm_tx(
                    99,
                    from_addr=CLEAN_PEER_ETH,
                    to_addr=TARGET_ETH,
                    amount="12000",
                    block_time=T_REF,
                )
            ]
        ),
        DEFAULT_RULES,
    )[0]
    combined_res = res.model_copy(
        update={"findings": [*res.findings, fresh_finding], "risk_score": 100}
    )

    # Verify STR Draft Report HTML renders neutral Chinese typology names
    html = render_report_html(
        bundle=res.bundle,
        findings=combined_res.findings,
        risk_score=100,
        explanation=None,
        grounding=None,
    )
    assert "疑似基準線突變且上游涉混幣／高風險觀察地址" in html
    assert "疑似零歷史新錢包＋大額吞吐異常" in html

    # Verify Evidence Package CSV includes new findings safely
    forensics = analyze_case_forensics(res.bundle, data_dir=tmp_path)
    pkg = build_evidence_package(combined_res, forensics)
    alerts_csv = pkg.alerts_csv_bytes.decode("utf-8-sig")
    assert "baseline_spike_taint" in alerts_csv
    assert "fresh_wallet_throughput" in alerts_csv

    # Verify Behavioral Radar + Streamlit UI red banners & strict compliance wording
    radar = analyze_behavioral_radar(res.bundle, data_dir=tmp_path)
    age_text = format_wallet_age_summary(radar)
    assert "錢包首筆交易時間：" in age_text
    assert "UTC+8" in age_text
    b_rows = build_behavioral_baseline_rows(radar)
    assert b_rows[0]["單筆暴增倍數"] == "15.00 倍"

    fake_st = _FakeStreamlit()
    monkeypatch.setattr(ui_app, "st", fake_st)
    ui_app._render_result(combined_res, base_cfg=app_cfg)

    assert any("【高風險紅色警示】" in err for err in fake_st.errors)
    assert any("【免洗新錢包異常雷達】" in err for err in fake_st.errors)
    assert any("上游污點溯源提示" in err for err in fake_st.errors)

    full_ui_text = "\n".join(fake_st.texts)
    for forbidden in ("受污染人頭戶", "詐騙集團", "洗錢者", "犯罪者", "確認洗錢"):
        assert forbidden not in full_ui_text
        assert forbidden not in html
