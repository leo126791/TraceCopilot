"""Rapid aggregation (fan-in from multiple senders) deterministic detector."""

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
class _InboundEvent:
    tx_hash: str
    block_time: datetime
    senders: tuple[str, ...]
    amount: Decimal


def _find_best_window(
    events: list[_InboundEvent],
    *,
    window: timedelta,
    min_tx_count: int,
    min_unique_senders: int,
) -> list[_InboundEvent] | None:
    ordered = sorted(events, key=lambda e: (e.block_time, e.tx_hash))
    best: list[_InboundEvent] | None = None
    best_key: tuple[int, int] = (-1, -1)

    right = 0
    for left in range(len(ordered)):
        start_time = ordered[left].block_time
        while right < len(ordered) and ordered[right].block_time - start_time <= window:
            right += 1
        window_events = ordered[left:right]
        if len(window_events) < min_tx_count:
            continue
        unique_senders = {s for e in window_events for s in e.senders}
        if len(unique_senders) < min_unique_senders:
            continue
        score_key = (len(unique_senders), len(window_events))
        if score_key > best_key:
            best_key = score_key
            best = window_events
    return best


class RapidAggregationDetector:
    """Detect rapid fan-in into ``target_address`` from multiple distinct senders."""

    name = "rapid_aggregation"
    version = "0.1.0"

    def detect(self, bundle: CaseBundle, cfg: RuleConfig) -> list[Finding]:
        entry = get_enabled_rule(cfg, self.name)
        if entry is None:
            return []

        window = timedelta(minutes=param_int(entry, "window_minutes", 60))
        min_tx_count = param_int(entry, "min_tx_count", 4)
        min_unique = param_int(entry, "min_unique_senders", 4)
        min_evm = param_decimal(entry, "min_single_amount_evm", "10")
        min_btc = Decimal(param_int(entry, "min_single_sat_btc", 10_000))
        target = bundle.target_address.lower()

        grouped: dict[str, list[_InboundEvent]] = {}
        for tx in bundle.transactions:
            if isinstance(tx, EvmTransfer):
                if (
                    tx.to_addr is None
                    or tx.to_addr.lower() != target
                    or tx.from_addr.lower() == target
                    or tx.amount < min_evm
                ):
                    continue
                symbol, contract = evm_asset_key(tx)
                asset_label = symbol if not contract else f"{symbol}:{contract}"
                grouped.setdefault(asset_label, []).append(
                    _InboundEvent(
                        tx_hash=tx.tx_hash,
                        block_time=tx.block_time,
                        senders=(tx.from_addr.lower(),),
                        amount=tx.amount,
                    )
                )
            elif isinstance(tx, BtcTransaction) and tx.block_time is not None:
                is_self_spend = any(
                    leg.address is not None and leg.address.lower() == target for leg in tx.inputs
                )
                if is_self_spend:
                    continue
                received_sat = sum(
                    leg.value_sat
                    for leg in tx.outputs
                    if leg.address is not None and leg.address.lower() == target
                )
                if Decimal(received_sat) < min_btc:
                    continue
                senders = tuple(
                    dedupe_preserve_order(
                        leg.address.lower()
                        for leg in tx.inputs
                        if leg.address is not None and leg.address.lower() != target
                    )
                )
                if not senders:
                    continue
                grouped.setdefault("SAT", []).append(
                    _InboundEvent(
                        tx_hash=tx.tx_hash,
                        block_time=tx.block_time,
                        senders=senders,
                        amount=Decimal(received_sat),
                    )
                )

        return self._build_findings(
            grouped=grouped,
            target=target,
            entry=entry,
            window=window,
            min_tx_count=min_tx_count,
            min_unique=min_unique,
        )

    def _build_findings(
        self,
        *,
        grouped: dict[str, list[_InboundEvent]],
        target: str,
        entry: RuleEntry,
        window: timedelta,
        min_tx_count: int,
        min_unique: int,
    ) -> list[Finding]:
        findings: list[Finding] = []
        for asset_label in sorted(grouped):
            best = _find_best_window(
                grouped[asset_label],
                window=window,
                min_tx_count=min_tx_count,
                min_unique_senders=min_unique,
            )
            if best is None:
                continue
            tx_hashes = dedupe_preserve_order(e.tx_hash for e in best)
            senders = dedupe_preserve_order(s for e in best for s in e.senders)
            total = sum((e.amount for e in best), Decimal(0))
            span_seconds = int((best[-1].block_time - best[0].block_time).total_seconds())
            findings.append(
                Finding(
                    pattern="rapid_aggregation",
                    tx_hashes=tx_hashes,
                    addresses=[target, *senders],
                    params={
                        "asset": asset_label.split(":")[0],
                        "tx_count": len(best),
                        "unique_senders": len(senders),
                        "window_seconds": span_seconds,
                        "total_amount": format_decimal(total),
                    },
                    score_contribution=entry.score_weight,
                    rule_version=self.version,
                    provisional=entry.provisional,
                )
            )
        return findings
