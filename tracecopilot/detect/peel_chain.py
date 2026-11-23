"""Peel-chain deterministic detector for EVM transfers and BTC UTXO chains."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta
from decimal import Decimal

from tracecopilot.config import RuleConfig, RuleEntry
from tracecopilot.detect.base import (
    dedupe_preserve_order,
    evm_asset_key,
    format_decimal,
    get_enabled_rule,
    param_decimal,
    param_int,
)
from tracecopilot.domain import BtcTransaction, CaseBundle, EvmTransfer, Finding


@dataclass(frozen=True)
class _EvmHop:
    tx: EvmTransfer
    from_addr: str
    to_addr: str


@dataclass(frozen=True)
class _BtcPeelHop:
    tx_hash: str
    block_time: datetime
    input_addrs: frozenset[str]
    continuing_addr: str
    continuing_sat: Decimal
    total_out_sat: Decimal
    involved_addrs: tuple[str, ...]


def _longest_evm_peel_chain(
    transfers: list[EvmTransfer],
    *,
    min_hops: int,
    max_hop_gap: timedelta,
    min_retention: Decimal,
    max_retention: Decimal,
    min_initial: Decimal,
) -> list[EvmTransfer] | None:
    ordered = [
        _EvmHop(tx=t, from_addr=t.from_addr.lower(), to_addr=t.to_addr.lower())
        for t in sorted(
            (t for t in transfers if t.to_addr is not None and t.amount > 0),
            key=lambda t: (
                t.block_time,
                t.tx_hash,
                t.log_index if t.log_index is not None else -1,
            ),
        )
        if t.to_addr is not None
    ]
    by_sender: dict[str, list[int]] = {}
    for idx, hop in enumerate(ordered):
        by_sender.setdefault(hop.from_addr, []).append(idx)

    best_chain: list[EvmTransfer] | None = None

    def _dfs(path: list[int], visited_addrs: set[str]) -> list[int]:
        last = ordered[path[-1]]
        best_local = path
        for nxt_idx in by_sender.get(last.to_addr, ()):
            if nxt_idx <= path[-1]:
                continue
            nxt = ordered[nxt_idx]
            gap = nxt.tx.block_time - last.tx.block_time
            if gap < timedelta(0) or gap > max_hop_gap:
                continue
            if (
                nxt.tx.amount < last.tx.amount * min_retention
                or nxt.tx.amount > last.tx.amount * max_retention
            ):
                continue
            if nxt.to_addr in visited_addrs:
                continue
            candidate = _dfs([*path, nxt_idx], visited_addrs | {nxt.to_addr})
            if len(candidate) > len(best_local):
                best_local = candidate
        return best_local

    for start_idx, start_hop in enumerate(ordered):
        if start_hop.tx.amount < min_initial or start_hop.from_addr == start_hop.to_addr:
            continue
        chain_indices = _dfs([start_idx], {start_hop.from_addr, start_hop.to_addr})
        if len(chain_indices) < min_hops:
            continue
        chain = [ordered[i].tx for i in chain_indices]
        if best_chain is None or len(chain) > len(best_chain):
            best_chain = chain
    return best_chain


def _extract_btc_hop(
    tx: BtcTransaction,
    *,
    min_retention: Decimal,
    max_retention: Decimal,
) -> _BtcPeelHop | None:
    if tx.block_time is None or len(tx.outputs) < 2:
        return None
    total_out = sum(leg.value_sat for leg in tx.outputs)
    if total_out <= 0:
        return None
    largest = max(tx.outputs, key=lambda leg: leg.value_sat)
    if largest.address is None:
        return None
    cont_sat = Decimal(largest.value_sat)
    total_dec = Decimal(total_out)
    if cont_sat < total_dec * min_retention or cont_sat > total_dec * max_retention:
        return None
    input_addrs = frozenset(leg.address.lower() for leg in tx.inputs if leg.address is not None)
    involved = tuple(
        dedupe_preserve_order(
            leg.address.lower() for leg in [*tx.inputs, *tx.outputs] if leg.address is not None
        )
    )
    return _BtcPeelHop(
        tx_hash=tx.tx_hash,
        block_time=tx.block_time,
        input_addrs=input_addrs,
        continuing_addr=largest.address.lower(),
        continuing_sat=cont_sat,
        total_out_sat=total_dec,
        involved_addrs=involved,
    )


def _longest_btc_peel_chain(
    txs: list[BtcTransaction],
    *,
    min_hops: int,
    max_hop_gap: timedelta,
    min_retention: Decimal,
    max_retention: Decimal,
    min_initial_sat: Decimal,
) -> list[_BtcPeelHop] | None:
    hops = [
        hop
        for tx in txs
        if (hop := _extract_btc_hop(tx, min_retention=min_retention, max_retention=max_retention))
        is not None
    ]
    hops.sort(key=lambda h: (h.block_time, h.tx_hash))

    by_input: dict[str, list[int]] = {}
    for idx, hop in enumerate(hops):
        for addr in hop.input_addrs:
            by_input.setdefault(addr, []).append(idx)

    best_chain: list[_BtcPeelHop] | None = None

    def _dfs(path: list[int], visited_txs: set[str]) -> list[int]:
        last = hops[path[-1]]
        best_local = path
        for nxt_idx in by_input.get(last.continuing_addr, ()):
            if nxt_idx <= path[-1]:
                continue
            nxt = hops[nxt_idx]
            if nxt.tx_hash in visited_txs:
                continue
            gap = nxt.block_time - last.block_time
            if gap < timedelta(0) or gap > max_hop_gap:
                continue
            if (
                nxt.continuing_sat < last.continuing_sat * min_retention
                or nxt.continuing_sat > last.continuing_sat * max_retention
            ):
                continue
            candidate = _dfs([*path, nxt_idx], visited_txs | {nxt.tx_hash})
            if len(candidate) > len(best_local):
                best_local = candidate
        return best_local

    for start_idx, start_hop in enumerate(hops):
        if start_hop.total_out_sat < min_initial_sat:
            continue
        chain_indices = _dfs([start_idx], {start_hop.tx_hash})
        if len(chain_indices) < min_hops:
            continue
        chain = [hops[i] for i in chain_indices]
        if best_chain is None or len(chain) > len(best_chain):
            best_chain = chain
    return best_chain


class PeelChainDetector:
    """Detect sequential peeling chains across EVM transfers or BTC UTXO transactions."""

    name = "peel_chain"
    version = "0.1.0"

    def detect(self, bundle: CaseBundle, cfg: RuleConfig) -> list[Finding]:
        entry = get_enabled_rule(cfg, self.name)
        if entry is None:
            return []

        min_hops = param_int(entry, "min_hops", 3)
        max_hop_gap = timedelta(minutes=param_int(entry, "max_hop_minutes", 60))
        min_retention = param_decimal(entry, "min_retention_ratio", "0.50")
        max_retention = param_decimal(entry, "max_retention_ratio", "0.99")
        min_evm = param_decimal(entry, "min_initial_amount_evm", "100")
        min_btc = Decimal(param_int(entry, "min_initial_sat_btc", 100_000))

        evm_grouped: dict[str, list[EvmTransfer]] = {}
        btc_txs: list[BtcTransaction] = []
        for tx in bundle.transactions:
            if isinstance(tx, EvmTransfer):
                symbol, contract = evm_asset_key(tx)
                asset_label = symbol if not contract else f"{symbol}:{contract}"
                evm_grouped.setdefault(asset_label, []).append(tx)
            else:
                btc_txs.append(tx)

        findings: list[Finding] = []
        for asset_label in sorted(evm_grouped):
            evm_chain = _longest_evm_peel_chain(
                evm_grouped[asset_label],
                min_hops=min_hops,
                max_hop_gap=max_hop_gap,
                min_retention=min_retention,
                max_retention=max_retention,
                min_initial=min_evm,
            )
            if evm_chain is not None:
                findings.append(self._evm_finding(asset_label, evm_chain, entry))

        if btc_txs:
            btc_chain = _longest_btc_peel_chain(
                btc_txs,
                min_hops=min_hops,
                max_hop_gap=max_hop_gap,
                min_retention=min_retention,
                max_retention=max_retention,
                min_initial_sat=min_btc,
            )
            if btc_chain is not None:
                findings.append(self._btc_finding(btc_chain, entry))

        return findings

    def _evm_finding(
        self,
        asset_label: str,
        chain: list[EvmTransfer],
        entry: RuleEntry,
    ) -> Finding:
        tx_hashes = dedupe_preserve_order(t.tx_hash for t in chain)
        addresses = dedupe_preserve_order(
            addr
            for t in chain
            for addr in (t.from_addr.lower(), t.to_addr.lower() if t.to_addr is not None else "")
            if addr
        )
        max_gap = max(
            int((chain[i + 1].block_time - chain[i].block_time).total_seconds())
            for i in range(len(chain) - 1)
        )
        return Finding(
            pattern="peel_chain",
            tx_hashes=tx_hashes,
            addresses=addresses,
            params={
                "asset": asset_label.split(":")[0],
                "hop_count": len(chain),
                "max_hop_seconds": max_gap,
                "initial_amount": format_decimal(chain[0].amount),
                "final_amount": format_decimal(chain[-1].amount),
            },
            score_contribution=entry.score_weight,
            rule_version=self.version,
            provisional=entry.provisional,
        )

    def _btc_finding(self, chain: list[_BtcPeelHop], entry: RuleEntry) -> Finding:
        tx_hashes = dedupe_preserve_order(h.tx_hash for h in chain)
        addresses = dedupe_preserve_order(addr for h in chain for addr in h.involved_addrs)
        max_gap = max(
            int((chain[i + 1].block_time - chain[i].block_time).total_seconds())
            for i in range(len(chain) - 1)
        )
        return Finding(
            pattern="peel_chain",
            tx_hashes=tx_hashes,
            addresses=addresses,
            params={
                "asset": "SAT",
                "hop_count": len(chain),
                "max_hop_seconds": max_gap,
                "initial_amount": format_decimal(chain[0].total_out_sat),
                "final_amount": format_decimal(chain[-1].continuing_sat),
            },
            score_contribution=entry.score_weight,
            rule_version=self.version,
            provisional=entry.provisional,
        )
