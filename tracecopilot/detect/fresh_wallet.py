"""Dynamic behavioral detector 1: Fresh Wallet + High-Value Throughput Radar.

Flags newly active wallets (true first on-chain transaction within ``max_wallet_age_hours``,
default 24h) that immediately process high-volume stablecoin or native asset flows,
even when the address is absent from static blacklists.

Pure deterministic function (SKILL.md §4-C & architecture-and-contracts.md §4):
- Never calls ``datetime.now()``; uses ``Coverage.first_seen_utc`` / ``bundle`` timestamps.
- Never guesses wallet age when ``Coverage.complete`` is False and ``first_seen_utc`` is unknown.
- Uses ``Decimal`` exclusively for amounts (zero ``float``).
"""

from __future__ import annotations

from datetime import datetime
from decimal import Decimal

from tracecopilot.config import RuleConfig
from tracecopilot.detect.base import (
    dedupe_preserve_order,
    format_decimal,
    get_enabled_rule,
    param_decimal,
    param_int,
)
from tracecopilot.detect.forensics import normalize_watchlist_key
from tracecopilot.domain import BtcTransaction, CaseBundle, Chain, EvmTransfer, Finding

STABLECOIN_SYMBOLS: frozenset[str] = frozenset(
    {
        "USDT",
        "USDT0",
        "USDC",
        "USDC.E",
        "DAI",
        "FDUSD",
        "PYUSD",
        "USDE",
        "TUSD",
        "BUSD",
        "USDP",
    }
)


def resolve_target_first_seen_utc(bundle: CaseBundle) -> tuple[datetime | None, datetime | None]:
    """Return ``(first_seen_utc, newest_target_utc)`` if wallet creation window is verifiable.

    Returns ``(None, None)`` when history was truncated without a verified ``first_seen_utc``.
    """
    target_norm = normalize_watchlist_key(bundle.target_address)
    target_times: list[datetime] = []

    for tx in bundle.transactions:
        if tx.block_time is None:
            continue
        if isinstance(tx, EvmTransfer):
            touches = normalize_watchlist_key(tx.from_addr) == target_norm or (
                tx.to_addr is not None and normalize_watchlist_key(tx.to_addr) == target_norm
            )
            if touches:
                target_times.append(tx.block_time)
        elif isinstance(tx, BtcTransaction):
            touches = any(
                leg.address is not None and normalize_watchlist_key(leg.address) == target_norm
                for leg in [*tx.inputs, *tx.outputs]
            )
            if touches:
                target_times.append(tx.block_time)

    if not target_times:
        return None, None

    min_tx_time = min(target_times)
    max_tx_time = max(target_times)

    if bundle.coverage.first_seen_utc is not None:
        return min(bundle.coverage.first_seen_utc, min_tx_time), max_tx_time
    if bundle.coverage.complete:
        return min_tx_time, max_tx_time
    return None, None


class FreshWalletThroughputDetector:
    """Detect zero-history fresh wallets (<24h old) moving large stablecoin/native volume."""

    name = "fresh_wallet_throughput"
    version = "0.1.0"

    def detect(self, bundle: CaseBundle, cfg: RuleConfig) -> list[Finding]:
        entry = get_enabled_rule(cfg, self.name)
        if entry is None:
            return []

        first_seen, newest_seen = resolve_target_first_seen_utc(bundle)
        if first_seen is None or newest_seen is None:
            return []

        max_age_hours = param_int(entry, "max_wallet_age_hours", 24)
        age_seconds = int((newest_seen - first_seen).total_seconds())
        if age_seconds < 0 or age_seconds > max_age_hours * 3600:
            return []

        target_norm = normalize_watchlist_key(bundle.target_address)

        if bundle.chain == Chain.ETHEREUM:
            min_stable = param_decimal(entry, "min_stablecoin_volume", "10000")
            min_eth = param_decimal(entry, "min_native_eth_volume", "5")

            stable_vol = Decimal(0)
            stable_hashes: list[str] = []
            stable_addrs: list[str] = [bundle.target_address]
            stable_symbols: set[str] = set()

            eth_vol = Decimal(0)
            eth_hashes: list[str] = []
            eth_addrs: list[str] = [bundle.target_address]

            for tx in bundle.transactions:
                if not isinstance(tx, EvmTransfer) or tx.amount <= Decimal(0):
                    continue
                f_norm = normalize_watchlist_key(tx.from_addr)
                t_norm = normalize_watchlist_key(tx.to_addr) if tx.to_addr is not None else ""
                if f_norm != target_norm and t_norm != target_norm:
                    continue

                peer = tx.to_addr if f_norm == target_norm else tx.from_addr
                sym_upper = tx.asset_symbol.strip().upper()
                if sym_upper in STABLECOIN_SYMBOLS:
                    stable_vol += tx.amount
                    stable_hashes.append(tx.tx_hash)
                    stable_symbols.add(sym_upper)
                    if peer:
                        stable_addrs.append(peer)
                elif sym_upper == "ETH":
                    eth_vol += tx.amount
                    eth_hashes.append(tx.tx_hash)
                    if peer:
                        eth_addrs.append(peer)

            if stable_vol >= min_stable:
                return [
                    Finding(
                        pattern="fresh_wallet_throughput",
                        tx_hashes=dedupe_preserve_order(stable_hashes),
                        addresses=dedupe_preserve_order(stable_addrs),
                        params={
                            "asset_group": "/".join(sorted(stable_symbols)) or "STABLECOIN",
                            "wallet_age_seconds": age_seconds,
                            "max_wallet_age_hours": max_age_hours,
                            "first_seen_utc": first_seen.isoformat(),
                            "throughput_amount": format_decimal(stable_vol),
                            "tx_count": len(dedupe_preserve_order(stable_hashes)),
                        },
                        score_contribution=entry.score_weight,
                        rule_version=self.version,
                        provisional=entry.provisional,
                    )
                ]

            if eth_vol >= min_eth:
                return [
                    Finding(
                        pattern="fresh_wallet_throughput",
                        tx_hashes=dedupe_preserve_order(eth_hashes),
                        addresses=dedupe_preserve_order(eth_addrs),
                        params={
                            "asset_group": "ETH",
                            "wallet_age_seconds": age_seconds,
                            "max_wallet_age_hours": max_age_hours,
                            "first_seen_utc": first_seen.isoformat(),
                            "throughput_amount": format_decimal(eth_vol),
                            "tx_count": len(dedupe_preserve_order(eth_hashes)),
                        },
                        score_contribution=entry.score_weight,
                        rule_version=self.version,
                        provisional=entry.provisional,
                    )
                ]
            return []

        # Bitcoin UTXO throughput involving target_address
        min_btc_sat = param_int(entry, "min_btc_volume_sat", 10_000_000)
        btc_vol_sat = 0
        btc_hashes: list[str] = []
        btc_addrs: list[str] = [bundle.target_address]

        for tx in bundle.transactions:
            if not isinstance(tx, BtcTransaction) or tx.block_time is None:
                continue
            in_sat = sum(
                leg.value_sat
                for leg in tx.inputs
                if leg.address is not None and normalize_watchlist_key(leg.address) == target_norm
            )
            out_sat = sum(
                leg.value_sat
                for leg in tx.outputs
                if leg.address is not None and normalize_watchlist_key(leg.address) == target_norm
            )
            if in_sat == 0 and out_sat == 0:
                continue
            # Avoid double-counting self-change when spending: count inbound value or net delta.
            tx_touch_sat = out_sat if in_sat == 0 else abs(in_sat - out_sat)
            btc_vol_sat += tx_touch_sat
            btc_hashes.append(tx.tx_hash)
            for leg in [*tx.inputs, *tx.outputs]:
                if leg.address is not None and normalize_watchlist_key(leg.address) != target_norm:
                    btc_addrs.append(leg.address)

        if btc_vol_sat >= min_btc_sat:
            return [
                Finding(
                    pattern="fresh_wallet_throughput",
                    tx_hashes=dedupe_preserve_order(btc_hashes),
                    addresses=dedupe_preserve_order(btc_addrs),
                    params={
                        "asset_group": "BTC_SAT",
                        "wallet_age_seconds": age_seconds,
                        "max_wallet_age_hours": max_age_hours,
                        "first_seen_utc": first_seen.isoformat(),
                        "throughput_amount": str(btc_vol_sat),
                        "tx_count": len(dedupe_preserve_order(btc_hashes)),
                    },
                    score_contribution=entry.score_weight,
                    rule_version=self.version,
                    provisional=entry.provisional,
                )
            ]
        return []
