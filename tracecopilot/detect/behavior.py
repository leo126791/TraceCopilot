"""Pure behavioral & structural on-chain anomaly detector (no OFAC/watchlist required)."""

from __future__ import annotations

from collections import defaultdict
from datetime import datetime
from decimal import Decimal

from tracecopilot.config import RuleConfig
from tracecopilot.detect.base import (
    dedupe_preserve_order,
    evm_asset_key,
    format_decimal,
    get_enabled_rule,
)
from tracecopilot.detect.forensics import (
    detect_bridge_interactions,
    detect_gas_fee_seeding,
    load_forensics_thresholds,
    normalize_watchlist_key,
)
from tracecopilot.domain import BtcTransaction, CaseBundle, EvmTransfer, Finding


class BehavioralSignalsDetector:
    """Promote high-signal on-chain behavioral clues into deterministic ``Finding``s."""

    name = "behavioral_signals"
    version = "0.1.0"

    def detect(self, bundle: CaseBundle, cfg: RuleConfig) -> list[Finding]:
        entry = get_enabled_rule(cfg, "pass_through")
        if entry is None:
            return []

        findings: list[Finding] = []
        target_norm = normalize_watchlist_key(bundle.target_address)
        thresholds = load_forensics_thresholds()

        # 1. Gas-fee seeding (external micro native gas -> rapid ERC-20 token drain)
        for alert in detect_gas_fee_seeding(bundle, thresholds):
            tx_hashes = dedupe_preserve_order([alert.gas_tx_hash, *alert.token_tx_hashes])
            addresses = dedupe_preserve_order(
                [bundle.target_address, alert.gas_provider, alert.funded_wallet]
            )
            findings.append(
                Finding(
                    pattern="pass_through",
                    tx_hashes=tx_hashes,
                    addresses=addresses,
                    params={
                        "signal_type": "gas_fee_seeding",
                        "gas_provider": alert.gas_provider,
                        "funded_wallet": alert.funded_wallet,
                        "gas_amount": alert.gas_amount_display,
                        "token_amount": alert.token_amount_display,
                        "delay_seconds": alert.delay_seconds,
                    },
                    score_contribution=entry.score_weight,
                    rule_version=self.version,
                    provisional=entry.provisional,
                )
            )

        # 2. Cross-chain bridge direct deposit / release on target_address
        for bridge in detect_bridge_interactions(bundle):
            if bridge.direction not in ("outbound_deposit", "inbound_release"):
                continue
            findings.append(
                Finding(
                    pattern="pass_through",
                    tx_hashes=list(bridge.tx_hashes),
                    addresses=[bundle.target_address, bridge.bridge_address],
                    params={
                        "signal_type": "bridge_interaction",
                        "protocol": bridge.protocol_name,
                        "direction": bridge.direction,
                        "peer_network": bridge.peer_network,
                        "asset": bridge.asset_symbol,
                        "total_amount": format_decimal(bridge.total_amount),
                    },
                    score_contribution=max(10, entry.score_weight - 5),
                    rule_version=self.version,
                    provisional=entry.provisional,
                )
            )

        # 3. Extended 24h relay (1h < span <= 24h) or multi-day concentrated sweep (>24h)
        min_evm = Decimal("500")
        min_btc = Decimal(500_000)
        min_ratio = Decimal("0.85")
        max_ratio = Decimal("1.05")
        max_recipients = 2

        in_totals: dict[str, Decimal] = defaultdict(lambda: Decimal(0))
        out_totals: dict[str, Decimal] = defaultdict(lambda: Decimal(0))
        asset_txs: dict[str, list[str]] = defaultdict(list)
        asset_times: dict[str, list[datetime]] = defaultdict(list)
        out_recipients: dict[str, set[str]] = defaultdict(set)
        in_senders: dict[str, set[str]] = defaultdict(set)

        for tx in bundle.transactions:
            if isinstance(tx, EvmTransfer):
                if tx.amount <= Decimal(0) or tx.to_addr is None:
                    continue
                symbol, contract = evm_asset_key(tx)
                asset_key = symbol if not contract else f"{symbol}:{contract}"
                f_norm = normalize_watchlist_key(tx.from_addr)
                t_norm = normalize_watchlist_key(tx.to_addr)
                if t_norm == target_norm and f_norm != target_norm:
                    in_totals[asset_key] += tx.amount
                    in_senders[asset_key].add(tx.from_addr)
                    asset_txs[asset_key].append(tx.tx_hash)
                    asset_times[asset_key].append(tx.block_time)
                elif f_norm == target_norm and t_norm != target_norm:
                    out_totals[asset_key] += tx.amount
                    out_recipients[asset_key].add(tx.to_addr)
                    asset_txs[asset_key].append(tx.tx_hash)
                    asset_times[asset_key].append(tx.block_time)
            elif isinstance(tx, BtcTransaction) and tx.block_time is not None:
                in_target = sum(
                    leg.value_sat
                    for leg in tx.inputs
                    if leg.address is not None
                    and normalize_watchlist_key(leg.address) == target_norm
                )
                out_target = sum(
                    leg.value_sat
                    for leg in tx.outputs
                    if leg.address is not None
                    and normalize_watchlist_key(leg.address) == target_norm
                )
                if in_target == 0 and out_target > 0:
                    in_totals["SAT"] += Decimal(out_target)
                    for leg in tx.inputs:
                        if leg.address is not None:
                            in_senders["SAT"].add(leg.address)
                    asset_txs["SAT"].append(tx.tx_hash)
                    asset_times["SAT"].append(tx.block_time)
                elif in_target > 0:
                    ext_outs = [
                        leg
                        for leg in tx.outputs
                        if leg.address is not None
                        and normalize_watchlist_key(leg.address) != target_norm
                    ]
                    ext_sat = sum(leg.value_sat for leg in ext_outs)
                    if ext_sat > 0:
                        out_totals["SAT"] += Decimal(ext_sat)
                        for leg in ext_outs:
                            if leg.address is not None:
                                out_recipients["SAT"].add(leg.address)
                        asset_txs["SAT"].append(tx.tx_hash)
                        asset_times["SAT"].append(tx.block_time)

        for asset_key in sorted(set(in_totals) & set(out_totals)):
            tot_in = in_totals[asset_key]
            tot_out = out_totals[asset_key]
            min_req = min_btc if asset_key == "SAT" else min_evm
            if tot_in < min_req:
                continue
            if tot_out < tot_in * min_ratio or tot_out > tot_in * max_ratio:
                continue
            recips = out_recipients[asset_key]
            if not recips or len(recips) > max_recipients:
                continue
            times = asset_times[asset_key]
            span_s = int((max(times) - min(times)).total_seconds()) if len(times) >= 2 else 0
            # <=1h sweeps are handled by PassThroughDetector (30m window)
            if span_s <= 3600:
                continue
            ratio_pct = int((tot_out * Decimal(100) / tot_in).to_integral_value())
            is_24h = span_s <= 86_400
            params: dict[str, str | int] = {
                "asset": asset_key.split(":")[0],
                "total_in": format_decimal(tot_in),
                "total_out": format_decimal(tot_out),
                "out_to_in_ratio_pct": ratio_pct,
                "unique_recipients": len(recips),
            }
            if is_24h:
                params["relay_mode"] = "extended_24h_relay"
                params["window_seconds"] = span_s
            else:
                params["signal_type"] = "high_turnover_sweep"
                params["span_days"] = max(1, span_s // 86_400)
            findings.append(
                Finding(
                    pattern="pass_through",
                    tx_hashes=dedupe_preserve_order(asset_txs[asset_key]),
                    addresses=dedupe_preserve_order(
                        [bundle.target_address, *sorted(in_senders[asset_key]), *sorted(recips)]
                    ),
                    params=params,
                    score_contribution=entry.score_weight,
                    rule_version=self.version,
                    provisional=entry.provisional,
                )
            )

        return findings
