"""Pass-through (rapid in-and-out fund forwarding) deterministic detector."""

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
class _FlowEvent:
    tx_hash: str
    block_time: datetime
    counterparties: tuple[str, ...]
    amount: Decimal


def _find_best_pass_through(
    inflows: list[_FlowEvent],
    outflows: list[_FlowEvent],
    *,
    window: timedelta,
    min_total: Decimal,
    min_ratio: Decimal,
    max_ratio: Decimal,
) -> tuple[list[_FlowEvent], list[_FlowEvent], Decimal, Decimal, int] | None:
    if not inflows or not outflows:
        return None
    ins = sorted(inflows, key=lambda e: (e.block_time, e.tx_hash))
    outs = sorted(outflows, key=lambda e: (e.block_time, e.tx_hash))

    best: tuple[list[_FlowEvent], list[_FlowEvent], Decimal, Decimal, int] | None = None
    best_total_in = Decimal(-1)

    for anchor in ins:
        t_start = anchor.block_time
        t_end = t_start + window
        win_in = [e for e in ins if t_start <= e.block_time <= t_end]
        win_out = [e for e in outs if t_start <= e.block_time <= t_end]
        if not win_out:
            continue
        total_in = sum((e.amount for e in win_in), Decimal(0))
        if total_in < min_total:
            continue
        total_out = sum((e.amount for e in win_out), Decimal(0))
        if total_out < total_in * min_ratio or total_out > total_in * max_ratio:
            continue
        span_seconds = int((win_out[-1].block_time - t_start).total_seconds())
        if total_in > best_total_in:
            best_total_in = total_in
            best = (win_in, win_out, total_in, total_out, span_seconds)
    return best


class PassThroughDetector:
    """Detect rapid inflow followed by nearly equivalent outflow on ``target_address``."""

    name = "pass_through"
    version = "0.1.0"

    def detect(self, bundle: CaseBundle, cfg: RuleConfig) -> list[Finding]:
        entry = get_enabled_rule(cfg, self.name)
        if entry is None:
            return []

        window = timedelta(minutes=param_int(entry, "window_minutes", 30))
        min_evm = param_decimal(entry, "min_total_amount_evm", "100")
        min_btc = Decimal(param_int(entry, "min_total_sat_btc", 100_000))
        min_ratio = param_decimal(entry, "min_out_to_in_ratio", "0.80")
        max_ratio = param_decimal(entry, "max_out_to_in_ratio", "1.05")
        target = bundle.target_address.lower()

        inflows: dict[str, list[_FlowEvent]] = {}
        outflows: dict[str, list[_FlowEvent]] = {}

        for tx in bundle.transactions:
            if isinstance(tx, EvmTransfer):
                if tx.amount <= 0 or tx.to_addr is None:
                    continue
                symbol, contract = evm_asset_key(tx)
                asset_label = symbol if not contract else f"{symbol}:{contract}"
                from_l = tx.from_addr.lower()
                to_l = tx.to_addr.lower()
                if to_l == target and from_l != target:
                    inflows.setdefault(asset_label, []).append(
                        _FlowEvent(tx.tx_hash, tx.block_time, (from_l,), tx.amount)
                    )
                elif from_l == target and to_l != target:
                    outflows.setdefault(asset_label, []).append(
                        _FlowEvent(tx.tx_hash, tx.block_time, (to_l,), tx.amount)
                    )
            elif isinstance(tx, BtcTransaction) and tx.block_time is not None:
                is_input = any(
                    leg.address is not None and leg.address.lower() == target for leg in tx.inputs
                )
                if is_input:
                    ext_outs = [
                        leg
                        for leg in tx.outputs
                        if leg.address is not None and leg.address.lower() != target
                    ]
                    out_sat = sum(leg.value_sat for leg in ext_outs)
                    if out_sat > 0:
                        cps = tuple(
                            dedupe_preserve_order(
                                leg.address.lower() for leg in ext_outs if leg.address is not None
                            )
                        )
                        outflows.setdefault("SAT", []).append(
                            _FlowEvent(tx.tx_hash, tx.block_time, cps, Decimal(out_sat))
                        )
                else:
                    in_sat = sum(
                        leg.value_sat
                        for leg in tx.outputs
                        if leg.address is not None and leg.address.lower() == target
                    )
                    if in_sat > 0:
                        cps = tuple(
                            dedupe_preserve_order(
                                leg.address.lower()
                                for leg in tx.inputs
                                if leg.address is not None and leg.address.lower() != target
                            )
                        )
                        inflows.setdefault("SAT", []).append(
                            _FlowEvent(tx.tx_hash, tx.block_time, cps, Decimal(in_sat))
                        )

        return self._build_findings(
            inflows=inflows,
            outflows=outflows,
            target=target,
            entry=entry,
            window=window,
            min_evm=min_evm,
            min_btc=min_btc,
            min_ratio=min_ratio,
            max_ratio=max_ratio,
        )

    def _build_findings(
        self,
        *,
        inflows: dict[str, list[_FlowEvent]],
        outflows: dict[str, list[_FlowEvent]],
        target: str,
        entry: RuleEntry,
        window: timedelta,
        min_evm: Decimal,
        min_btc: Decimal,
        min_ratio: Decimal,
        max_ratio: Decimal,
    ) -> list[Finding]:
        findings: list[Finding] = []
        for asset_label in sorted(set(inflows) & set(outflows)):
            min_total = min_btc if asset_label == "SAT" else min_evm
            matched = _find_best_pass_through(
                inflows[asset_label],
                outflows[asset_label],
                window=window,
                min_total=min_total,
                min_ratio=min_ratio,
                max_ratio=max_ratio,
            )
            if matched is None:
                continue
            win_in, win_out, total_in, total_out, span_seconds = matched
            tx_hashes = dedupe_preserve_order(e.tx_hash for e in [*win_in, *win_out])
            counterparties = dedupe_preserve_order(
                cp for e in [*win_in, *win_out] for cp in e.counterparties
            )
            ratio_pct = int((total_out * Decimal(100) / total_in).to_integral_value())
            findings.append(
                Finding(
                    pattern="pass_through",
                    tx_hashes=tx_hashes,
                    addresses=[target, *counterparties],
                    params={
                        "asset": asset_label.split(":")[0],
                        "in_tx_count": len(win_in),
                        "out_tx_count": len(win_out),
                        "total_in": format_decimal(total_in),
                        "total_out": format_decimal(total_out),
                        "out_to_in_ratio_pct": ratio_pct,
                        "window_seconds": span_seconds,
                    },
                    score_contribution=entry.score_weight,
                    rule_version=self.version,
                    provisional=entry.provisional,
                )
            )
        return findings
