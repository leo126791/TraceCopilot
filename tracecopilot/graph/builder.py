"""Deterministic NetworkX MultiDiGraph construction for EVM and BTC (utxo_tx_hub)."""

from __future__ import annotations

import html
import re
import unicodedata
from dataclasses import dataclass
from datetime import datetime
from decimal import Decimal
from zoneinfo import ZoneInfo

import networkx as nx

from tracecopilot.domain import BtcLeg, BtcTransaction, CaseBundle, Chain, EvmTransfer, Finding

EDGE_DERIVATION_EVM = "evm_direct_transfer"
EDGE_DERIVATION_BTC = "utxo_tx_hub"
MAX_BTC_DISPLAY_LEGS_PER_SIDE = 12

COLOR_TARGET = "#1d4ed8"
COLOR_FLAGGED = "#dc2626"
COLOR_COUNTERPARTY = "#64748b"
COLOR_CONTRACT_CREATION = "#7c3aed"
COLOR_NONSTANDARD_SCRIPT = "#94a3b8"
COLOR_BTC_TX_HUB = "#0f766e"
COLOR_BTC_TX_HUB_FLAGGED = "#ea580c"
COLOR_EDGE_NORMAL = "#94a3b8"
COLOR_EDGE_BTC = "#0d9488"

CONTRACT_CREATION_NODE = "<contract-creation>"
NONSTANDARD_SCRIPT_NODE = "<non-standard-script>"

_TAIPEI_TZ = ZoneInfo("Asia/Taipei")
_SAFE_SYMBOL_RE = re.compile(r"[A-Za-z0-9 ._\-]{1,32}")
_INVALID_ASSET_PLACEHOLDER = "<invalid-token-name>"


@dataclass(frozen=True)
class GraphMetadata:
    """Summary metadata and legend items describing a built transaction graph."""

    case_id: str
    chain: Chain
    edge_derivation: str
    node_count: int
    edge_count: int
    finding_tx_count: int
    derived_edge_count: int
    legend_items: tuple[tuple[str, str], ...]
    omitted_btc_legs: int = 0


def _sanitize_symbol(raw: str) -> str:
    normalized = unicodedata.normalize("NFKC", raw.strip())
    return normalized if _SAFE_SYMBOL_RE.fullmatch(normalized) else _INVALID_ASSET_PLACEHOLDER


def _shorten_address(addr: str) -> str:
    if len(addr) <= 16:
        return addr
    return f"{addr[:8]}...{addr[-6:]}"


def _format_time_taipei(dt: datetime | None) -> str:
    if dt is None:
        return "未確認（無區塊時間）"
    return dt.astimezone(_TAIPEI_TZ).strftime("%Y-%m-%d %H:%M:%S UTC+8")


def _decimal_edge_width(amount: Decimal) -> int:
    """Map a positive ``Decimal`` monotonically to integer edge width ``1..8`` without floats."""
    if amount <= 0:
        return 1
    magnitude = max(0, amount.adjusted())
    return max(1, min(8, 2 + magnitude))


def _ensure_address_node(
    graph: nx.MultiDiGraph,
    address: str,
    *,
    target_lower: str,
    flagged_addrs: set[str],
) -> str:
    node_id = address.lower() if address.startswith(("0x", "0X")) else address
    if node_id in graph:
        return node_id
    addr_lower = address.lower()
    if addr_lower == target_lower:
        role = "目標地址"
        color = COLOR_TARGET
        size = 26
    elif addr_lower in flagged_addrs:
        role = "涉入疑似態樣地址"
        color = COLOR_FLAGGED
        size = 22
    else:
        role = "關聯地址"
        color = COLOR_COUNTERPARTY
        size = 16

    graph.add_node(
        node_id,
        label=_shorten_address(node_id),
        color=color,
        shape="dot",
        size=size,
        role=role,
        title=f"{html.escape(role)}<br>{html.escape(node_id)}",
    )
    return node_id


def _ensure_special_node(
    graph: nx.MultiDiGraph,
    node_id: str,
    *,
    role: str,
    color: str,
    shape: str,
) -> str:
    if node_id not in graph:
        graph.add_node(
            node_id,
            label=node_id,
            color=color,
            shape=shape,
            size=16,
            role=role,
            title=f"{html.escape(role)}<br>{html.escape(node_id)}",
        )
    return node_id


def _add_evm_edge(
    graph: nx.MultiDiGraph,
    tx: EvmTransfer,
    *,
    target_lower: str,
    flagged_addrs: set[str],
    tx_patterns: dict[str, list[str]],
) -> None:
    src = _ensure_address_node(
        graph, tx.from_addr, target_lower=target_lower, flagged_addrs=flagged_addrs
    )
    if tx.to_addr is None:
        dst = _ensure_special_node(
            graph,
            CONTRACT_CREATION_NODE,
            role="合約建立目標",
            color=COLOR_CONTRACT_CREATION,
            shape="diamond",
        )
    else:
        dst = _ensure_address_node(
            graph, tx.to_addr, target_lower=target_lower, flagged_addrs=flagged_addrs
        )

    patterns = tuple(tx_patterns.get(tx.tx_hash.lower(), ()))
    flagged = bool(patterns)
    safe_symbol = _sanitize_symbol(tx.asset_symbol)
    time_str = _format_time_taipei(tx.block_time)
    pattern_line = f"<br>疑似態樣：{html.escape(', '.join(patterns))}" if flagged else ""
    title = (
        f"TxHash: {html.escape(tx.tx_hash)}"
        f"<br>資產：{html.escape(safe_symbol)} | 金額：{html.escape(str(tx.amount))}"
        f"<br>時間：{html.escape(time_str)}"
        f"{pattern_line}"
    )

    graph.add_edge(
        src,
        dst,
        tx_hash=tx.tx_hash,
        log_index=tx.log_index,
        edge_derivation=EDGE_DERIVATION_EVM,
        derived=False,
        flagged=flagged,
        patterns=patterns,
        asset_symbol=safe_symbol,
        amount=str(tx.amount),
        width=_decimal_edge_width(tx.amount),
        color=COLOR_FLAGGED if flagged else COLOR_EDGE_NORMAL,
        dashes=False,
        title=title,
    )


def _select_display_btc_legs(
    legs: list[BtcLeg],
    *,
    target_lower: str,
    flagged_addrs: set[str],
    max_legs: int,
) -> tuple[list[BtcLeg], int]:
    """Bound giant UTXO fan-in/fan-out for readable graph rendering while keeping key legs."""
    if len(legs) <= max_legs:
        return legs, 0

    priority_legs: list[BtcLeg] = []
    other_legs: list[BtcLeg] = []
    for leg in legs:
        addr_lower = (leg.address or "").lower()
        if addr_lower == target_lower or addr_lower in flagged_addrs:
            priority_legs.append(leg)
        else:
            other_legs.append(leg)

    other_legs.sort(key=lambda item: (-item.value_sat, item.index))
    remaining_slots = max(0, max_legs - len(priority_legs))
    selected = [*priority_legs, *other_legs[:remaining_slots]]
    selected.sort(key=lambda item: item.index)
    return selected, max(0, len(legs) - len(selected))


def _add_btc_utxo_hub(
    graph: nx.MultiDiGraph,
    tx: BtcTransaction,
    *,
    target_lower: str,
    flagged_addrs: set[str],
    tx_patterns: dict[str, list[str]],
    max_legs_per_side: int = MAX_BTC_DISPLAY_LEGS_PER_SIDE,
) -> tuple[int, int]:
    display_inputs, omitted_in = _select_display_btc_legs(
        tx.inputs,
        target_lower=target_lower,
        flagged_addrs=flagged_addrs,
        max_legs=max_legs_per_side,
    )
    display_outputs, omitted_out = _select_display_btc_legs(
        tx.outputs,
        target_lower=target_lower,
        flagged_addrs=flagged_addrs,
        max_legs=max_legs_per_side,
    )

    patterns = tuple(tx_patterns.get(tx.tx_hash.lower(), ()))
    flagged = bool(patterns)
    hub_id = f"tx:{tx.tx_hash}"
    time_str = _format_time_taipei(tx.block_time)
    pattern_line = f"<br>疑似態樣：{html.escape(', '.join(patterns))}" if flagged else ""
    omitted_line = (
        f"<br>圖譜精簡顯示：輸入保留 {len(display_inputs)}/{len(tx.inputs)} 筆、"
        f"輸出保留 {len(display_outputs)}/{len(tx.outputs)} 筆（完整 UTXO 見明細與證物包）"
        if (omitted_in > 0 or omitted_out > 0)
        else ""
    )
    hub_title = (
        f"BTC 交易中繼節點（utxo_tx_hub）"
        f"<br>TxHash: {html.escape(tx.tx_hash)}"
        f"<br>狀態：{'已確認' if tx.confirmed else '未確認'}"
        f"<br>時間：{html.escape(time_str)}"
        f"{pattern_line}"
        f"{omitted_line}"
    )
    if hub_id not in graph:
        graph.add_node(
            hub_id,
            label=f"TX {tx.tx_hash[:10]}...",
            color=COLOR_BTC_TX_HUB_FLAGGED if flagged else COLOR_BTC_TX_HUB,
            shape="box",
            size=18,
            role="BTC 交易節點",
            title=hub_title,
        )

    edge_color = COLOR_FLAGGED if flagged else COLOR_EDGE_BTC
    edges_added = 0

    for leg in display_inputs:
        if leg.address is None:
            src = _ensure_special_node(
                graph,
                NONSTANDARD_SCRIPT_NODE,
                role="非標準腳本",
                color=COLOR_NONSTANDARD_SCRIPT,
                shape="triangle",
            )
        else:
            src = _ensure_address_node(
                graph, leg.address, target_lower=target_lower, flagged_addrs=flagged_addrs
            )
        val_dec = Decimal(leg.value_sat)
        title = (
            f"UTXO 關聯邊（推導檢視｜輸入 #{leg.index}）"
            f"<br>TxHash: {html.escape(tx.tx_hash)}"
            f"<br>金額：{leg.value_sat} sat"
            f"<br>時間：{html.escape(time_str)}"
            f"{pattern_line}"
        )
        graph.add_edge(
            src,
            hub_id,
            tx_hash=tx.tx_hash,
            leg_kind="input",
            leg_index=leg.index,
            edge_derivation=EDGE_DERIVATION_BTC,
            derived=True,
            flagged=flagged,
            patterns=patterns,
            asset_symbol="SAT",
            amount=str(leg.value_sat),
            width=_decimal_edge_width(val_dec),
            color=edge_color,
            dashes=True,
            title=title,
        )
        edges_added += 1

    for leg in display_outputs:
        if leg.address is None:
            dst = _ensure_special_node(
                graph,
                NONSTANDARD_SCRIPT_NODE,
                role="非標準腳本",
                color=COLOR_NONSTANDARD_SCRIPT,
                shape="triangle",
            )
        else:
            dst = _ensure_address_node(
                graph, leg.address, target_lower=target_lower, flagged_addrs=flagged_addrs
            )
        val_dec = Decimal(leg.value_sat)
        title = (
            f"UTXO 關聯邊（推導檢視｜輸出 #{leg.index}）"
            f"<br>TxHash: {html.escape(tx.tx_hash)}"
            f"<br>金額：{leg.value_sat} sat"
            f"<br>時間：{html.escape(time_str)}"
            f"{pattern_line}"
        )
        graph.add_edge(
            hub_id,
            dst,
            tx_hash=tx.tx_hash,
            leg_kind="output",
            leg_index=leg.index,
            edge_derivation=EDGE_DERIVATION_BTC,
            derived=True,
            flagged=flagged,
            patterns=patterns,
            asset_symbol="SAT",
            amount=str(leg.value_sat),
            width=_decimal_edge_width(val_dec),
            color=edge_color,
            dashes=True,
            title=title,
        )
        edges_added += 1

    return edges_added, omitted_in + omitted_out


def build_transaction_graph(
    bundle: CaseBundle,
    findings: list[Finding],
    *,
    max_btc_legs_per_side: int = MAX_BTC_DISPLAY_LEGS_PER_SIDE,
) -> tuple[nx.MultiDiGraph, GraphMetadata]:
    """Build a deterministic ``nx.MultiDiGraph`` styled solely from ``bundle`` and ``findings``."""
    graph = nx.MultiDiGraph()
    target_lower = bundle.target_address.lower()
    flagged_addrs = {addr.lower() for f in findings for addr in f.addresses}
    tx_patterns: dict[str, list[str]] = {}
    for finding in findings:
        for tx_hash in finding.tx_hashes:
            key = tx_hash.lower()
            pats = tx_patterns.setdefault(key, [])
            if finding.pattern not in pats:
                pats.append(finding.pattern)

    # Always ensure the investigated target address node exists, even on empty history.
    _ensure_address_node(
        graph,
        bundle.target_address,
        target_lower=target_lower,
        flagged_addrs=flagged_addrs,
    )

    derived_edge_count = 0
    omitted_btc_legs = 0
    for tx in bundle.transactions:
        if isinstance(tx, EvmTransfer):
            _add_evm_edge(
                graph,
                tx,
                target_lower=target_lower,
                flagged_addrs=flagged_addrs,
                tx_patterns=tx_patterns,
            )
        else:
            added, omitted = _add_btc_utxo_hub(
                graph,
                tx,
                target_lower=target_lower,
                flagged_addrs=flagged_addrs,
                tx_patterns=tx_patterns,
                max_legs_per_side=max_btc_legs_per_side,
            )
            derived_edge_count += added
            omitted_btc_legs += omitted

    edge_derivation = EDGE_DERIVATION_BTC if bundle.chain == Chain.BITCOIN else EDGE_DERIVATION_EVM
    legend: list[tuple[str, str]] = [
        (COLOR_TARGET, "目標查詢地址"),
        (COLOR_FLAGGED, "涉入疑似態樣之地址／交易邊"),
        (COLOR_COUNTERPARTY, "一般關聯地址"),
    ]
    if bundle.chain == Chain.BITCOIN:
        legend.append((COLOR_BTC_TX_HUB, "BTC 交易中繼節點（utxo_tx_hub）"))
        legend.append((COLOR_EDGE_BTC, "虛線：UTXO 關聯邊（推導檢視，非直接一對一配對）"))

    meta = GraphMetadata(
        case_id=bundle.case_id,
        chain=bundle.chain,
        edge_derivation=edge_derivation,
        node_count=graph.number_of_nodes(),
        edge_count=graph.number_of_edges(),
        finding_tx_count=len(tx_patterns),
        derived_edge_count=derived_edge_count,
        legend_items=tuple(legend),
        omitted_btc_legs=omitted_btc_legs,
    )
    return graph, meta
