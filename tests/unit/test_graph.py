"""Unit tests for NetworkX graph construction and PyVis HTML export."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from decimal import Decimal
from pathlib import Path

from tracecopilot.domain import (
    BtcLeg,
    BtcTransaction,
    CaseBundle,
    Chain,
    Coverage,
    EvmTransfer,
    Finding,
    Provenance,
)
from tracecopilot.graph import (
    COLOR_COUNTERPARTY,
    COLOR_FLAGGED,
    COLOR_TARGET,
    EDGE_DERIVATION_BTC,
    EDGE_DERIVATION_EVM,
    build_transaction_graph,
    export_graph_html,
    render_pyvis_html,
)

T0 = datetime(2026, 11, 14, 12, 0, 0, tzinfo=UTC)
TARGET_ETH = "0x" + "1" * 40
PEER_FLAGGED = "0x" + "2" * 40
PEER_NORMAL = "0x" + "3" * 40
TX_1 = "0x" + "a" * 64
TX_2 = "0x" + "b" * 64
TX_3 = "0x" + "c" * 64
BTC_TARGET = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"
BTC_TX_1 = "1" * 64
BTC_TX_UNCONF = "2" * 64


def _prov(api: str = "etherscan_v2:tokentx") -> Provenance:
    return Provenance(source_api=api, fetched_at=T0, raw_ref="sha256:synthetic")


def _sample_evm_bundle() -> CaseBundle:
    transfers = [
        EvmTransfer(
            tx_hash=TX_1,
            log_index=None,
            block_time=T0,
            from_addr=TARGET_ETH,
            to_addr=PEER_FLAGGED,
            asset_symbol="ETH",
            asset_contract=None,
            decimals=18,
            amount_raw="1000000000000000000",
            amount=Decimal("1"),
            provenance=_prov("etherscan_v2:txlist"),
        ),
        # Parallel edge on the exact same (TARGET_ETH, PEER_FLAGGED) pair with malicious token name
        EvmTransfer(
            tx_hash=TX_2,
            log_index=0,
            block_time=T0 + timedelta(minutes=5),
            from_addr=TARGET_ETH,
            to_addr=PEER_FLAGGED,
            asset_symbol="<script>alert(1)</script>",
            asset_contract="0xdac17f958d2ee523a2206206994597c13d831ec7",
            decimals=6,
            amount_raw="100000000000",
            amount=Decimal("100000"),
            provenance=_prov("etherscan_v2:tokentx"),
        ),
        # Contract creation transfer (to_addr=None) and normal counterparty
        EvmTransfer(
            tx_hash=TX_3,
            log_index=None,
            block_time=T0 + timedelta(minutes=10),
            from_addr=PEER_NORMAL,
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
        case_id="case-graph-eth",
        chain=Chain.ETHEREUM,
        target_address=TARGET_ETH,
        transactions=transfers,
        coverage=Coverage(
            requested=50,
            returned=len(transfers),
            complete=True,
            oldest=T0,
            newest=T0 + timedelta(minutes=10),
            notes=[],
        ),
    )


def _sample_finding() -> Finding:
    return Finding(
        pattern="smurfing",
        tx_hashes=[TX_2],
        addresses=[TARGET_ETH, PEER_FLAGGED],
        params={"tx_count": 4},
        score_contribution=30,
        rule_version="0.1.0",
        provisional=True,
    )


def test_build_evm_graph_colors_widths_parallel_edges_and_sanitization() -> None:
    bundle = _sample_evm_bundle()
    graph, meta = build_transaction_graph(bundle, [_sample_finding()])

    assert meta.edge_derivation == EDGE_DERIVATION_EVM
    assert meta.derived_edge_count == 0
    assert meta.edge_count == 3
    assert meta.node_count == 4  # target, flagged, normal, <contract-creation>
    assert meta.finding_tx_count == 1

    # Node colors determined purely by bundle + findings (never LLM, no identity labels).
    assert graph.nodes[TARGET_ETH]["color"] == COLOR_TARGET
    assert graph.nodes[PEER_FLAGGED]["color"] == COLOR_FLAGGED
    assert graph.nodes[PEER_NORMAL]["color"] == COLOR_COUNTERPARTY
    assert "<contract-creation>" in graph.nodes

    # Node labels contain ONLY address (no token names, no accusatory labels).
    for node_id, attrs in graph.nodes(data=True):
        label = str(attrs["label"])
        assert "<script>" not in label
        assert "alert" not in label
        assert "交易所" not in label
        assert "詐騙" not in label
        if node_id.startswith("0x"):
            assert label.startswith("0x")

    # Parallel edges between TARGET_ETH -> PEER_FLAGGED both preserved in MultiDiGraph.
    parallel = graph.get_edge_data(TARGET_ETH, PEER_FLAGGED)
    assert parallel is not None
    assert len(parallel) == 2

    edges_by_tx = {data["tx_hash"]: data for data in parallel.values()}
    assert edges_by_tx[TX_1]["flagged"] is False
    assert edges_by_tx[TX_2]["flagged"] is True
    assert edges_by_tx[TX_2]["color"] == COLOR_FLAGGED
    # Larger amount (100000) gets strictly greater integer width than small amount (1).
    assert edges_by_tx[TX_2]["width"] > edges_by_tx[TX_1]["width"]
    # Untrusted token symbol is sanitized AND HTML-escaped in title.
    assert edges_by_tx[TX_2]["asset_symbol"] == "<invalid-token-name>"
    assert "<script>" not in edges_by_tx[TX_2]["title"]
    assert "&lt;invalid-token-name&gt;" in edges_by_tx[TX_2]["title"]


def test_build_btc_utxo_tx_hub_graph_preserves_multi_io_and_marks_derived() -> None:
    tx_confirmed = BtcTransaction(
        tx_hash=BTC_TX_1,
        confirmed=True,
        block_time=T0,
        inputs=[
            BtcLeg(index=0, address=BTC_TARGET, value_sat=100_000),
            BtcLeg(index=1, address="1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa", value_sat=50_000),
        ],
        outputs=[
            BtcLeg(index=0, address="3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy", value_sat=120_000),
            BtcLeg(index=1, address=None, value_sat=0),  # OP_RETURN non-standard script
        ],
        provenance=_prov("blockstream_esplora:address_txs"),
    )
    tx_unconf = BtcTransaction(
        tx_hash=BTC_TX_UNCONF,
        confirmed=False,
        block_time=None,
        inputs=[BtcLeg(index=0, address=BTC_TARGET, value_sat=40_000)],
        outputs=[BtcLeg(index=0, address="bc1qdest000", value_sat=39_000)],
        provenance=_prov("blockstream_esplora:address_txs"),
    )
    bundle = CaseBundle(
        case_id="case-graph-btc",
        chain=Chain.BITCOIN,
        target_address=BTC_TARGET,
        transactions=[tx_confirmed, tx_unconf],
        coverage=Coverage(requested=25, returned=2, complete=True, oldest=T0, newest=T0, notes=[]),
    )
    btc_finding = Finding(
        pattern="peel_chain",
        tx_hashes=[BTC_TX_1],
        addresses=[BTC_TARGET, "3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy"],
        params={"hop_count": 3},
        score_contribution=30,
        rule_version="0.1.0",
        provisional=True,
    )

    graph, meta = build_transaction_graph(bundle, [btc_finding])
    assert meta.edge_derivation == EDGE_DERIVATION_BTC
    assert meta.derived_edge_count == meta.edge_count == 6  # 2 in + 2 out + 1 in + 1 out
    assert any("UTXO 關聯邊" in label for _color, label in meta.legend_items)

    hub_id = f"tx:{BTC_TX_1}"
    assert hub_id in graph.nodes
    assert graph.nodes[hub_id]["shape"] == "box"
    # NO direct fabricated input -> output edge! All flows go via tx hub node.
    assert not graph.has_edge(BTC_TARGET, "3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy")
    assert graph.has_edge(BTC_TARGET, hub_id)
    assert graph.has_edge(hub_id, "3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy")
    assert graph.has_edge(hub_id, "<non-standard-script>")

    for _u, _v, data in graph.edges(data=True):
        assert data["edge_derivation"] == EDGE_DERIVATION_BTC
        assert data["derived"] is True
        assert data["dashes"] is True
        assert "UTXO 關聯邊" in data["title"]

    unconf_hub = f"tx:{BTC_TX_UNCONF}"
    unconf_edges = list(graph.out_edges(unconf_hub, data=True))
    assert len(unconf_edges) == 1
    assert "未確認" in unconf_edges[0][2]["title"]


def test_empty_bundle_and_pyvis_html_export(tmp_path: Path) -> None:
    empty_bundle = CaseBundle(
        case_id="case-empty",
        chain=Chain.ETHEREUM,
        target_address=TARGET_ETH,
        transactions=[],
        coverage=Coverage(
            requested=50, returned=0, complete=True, oldest=None, newest=None, notes=[]
        ),
    )
    graph, meta = build_transaction_graph(empty_bundle, [])
    assert meta.node_count == 1
    assert meta.edge_count == 0
    html_empty = render_pyvis_html(graph)
    assert "<html" in html_empty.lower()

    # Export full EVM bundle containing malicious token name and verify XSS payload is absent.
    out_file = tmp_path / "graphs" / "case-graph-eth.html"
    written_path, exported_meta = export_graph_html(
        _sample_evm_bundle(),
        [_sample_finding()],
        out_file,
    )
    assert written_path == out_file
    assert out_file.is_file()
    assert exported_meta.edge_count == 3
    html_content = out_file.read_text(encoding="utf-8")
    assert "vis" in html_content
    assert "<script>alert(1)</script>" not in html_content


def test_btc_graph_bounds_giant_batch_utxo_legs_while_keeping_priority_nodes() -> None:
    flagged_peer = "bc1qflaggedpeer00000000000000000000000000"
    outputs = [
        BtcLeg(index=i, address=f"bc1qbatch{i:04d}0000000000000000000000000", value_sat=1000 + i)
        for i in range(48)
    ]
    # Include tiny 1-sat target and 2-sat flagged legs that must NOT be dropped
    outputs.append(BtcLeg(index=48, address=BTC_TARGET, value_sat=1))
    outputs.append(BtcLeg(index=49, address=flagged_peer, value_sat=2))

    tx = BtcTransaction(
        tx_hash=BTC_TX_1,
        confirmed=True,
        block_time=T0,
        inputs=[BtcLeg(index=0, address=BTC_TARGET, value_sat=500_000)],
        outputs=outputs,
        provenance=_prov("blockstream_esplora:address_txs"),
    )
    bundle = CaseBundle(
        case_id="case-btc-giant",
        chain=Chain.BITCOIN,
        target_address=BTC_TARGET,
        transactions=[tx],
        coverage=Coverage(requested=25, returned=1, complete=True, oldest=T0, newest=T0, notes=[]),
    )
    finding = Finding(
        pattern="smurfing",
        tx_hashes=[BTC_TX_1],
        addresses=[BTC_TARGET, flagged_peer],
        params={"recipient_count": 50},
        score_contribution=30,
        rule_version="0.1.0",
        provisional=True,
    )

    graph, meta = build_transaction_graph(bundle, [finding])
    assert meta.omitted_btc_legs == 38  # 50 outputs capped to 12
    assert meta.derived_edge_count == 13  # 1 input + 12 displayed outputs
    assert BTC_TARGET in graph.nodes
    assert flagged_peer in graph.nodes
    assert "圖譜精簡顯示" in graph.nodes[f"tx:{BTC_TX_1}"]["title"]
