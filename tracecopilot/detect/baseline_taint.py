"""Dynamic behavioral detector 2: 30-Day Behavioral Baseline Spike + Multi-Hop Taint Analysis.

Detects "aged / nurtured" wallets whose recent single-transaction volume surges >= 10x
above their 30-day historical average, and traces 1..3 hops upstream to check whether
the funding trail touches documented high-risk / mixer watchlist addresses (OFAC SDN
mixers/designations, local analyst watchlist, or suspected CoinJoin transactions).

Compliance & purity guarantees (SKILL.md §4-A & §4-C):
- Pure function of ``bundle``, ``cfg``, and explicit ``watchlist_entries`` (no clock, no I/O).
- Uses ``Decimal`` exclusively for averages and spike ratios (zero ``float``).
- Emits neutral compliance patterns (``baseline_spike_taint`` / ``baseline_spike``); never
  infers real-world human identity.
"""

from __future__ import annotations

from collections import Counter, defaultdict, deque
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta
from decimal import ROUND_HALF_UP, Decimal

from tracecopilot.config import RuleConfig, RuleEntry
from tracecopilot.detect.base import (
    dedupe_preserve_order,
    format_decimal,
    get_enabled_rule,
    param_decimal,
    param_int,
)
from tracecopilot.detect.forensics import (
    WatchlistEntry,
    load_ofac_watchlist,
    normalize_watchlist_key,
)
from tracecopilot.detect.fresh_wallet import resolve_target_first_seen_utc
from tracecopilot.domain import BtcTransaction, CaseBundle, Chain, EvmTransfer, Finding


@dataclass(frozen=True)
class _UpstreamEdge:
    sender_norm: str
    sender_display: str
    tx_hash: str
    block_time: datetime | None


@dataclass(frozen=True)
class UpstreamTaintMatch:
    """Shortest verified upstream taint path from a high-risk/mixer source to target."""

    hop_count: int
    source_address: str
    source_label: str
    path_addresses: tuple[str, ...]
    path_tx_hashes: tuple[str, ...]


@dataclass(frozen=True)
class AssetBaselineMetric:
    """Computed 30-day historical average vs. recent 24h peak for one asset."""

    asset_symbol: str
    baseline_tx_count: int
    baseline_avg: Decimal
    recent_max_amount: Decimal
    recent_max_tx_hash: str
    spike_ratio: Decimal | None


@dataclass(frozen=True)
class BehavioralRadarSummary:
    """Deterministic summary of dynamic wallet behavior for UI radar display."""

    first_seen_utc: datetime | None
    newest_seen_utc: datetime | None
    wallet_age_hours: Decimal | None
    is_fresh_24h: bool
    asset_baselines: tuple[AssetBaselineMetric, ...]
    upstream_taint: UpstreamTaintMatch | None


def _quant2(val: Decimal) -> Decimal:
    return val.quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)


def trace_upstream_taint(
    bundle: CaseBundle,
    *,
    max_hops: int = 3,
    watchlist_entries: Sequence[WatchlistEntry] | None = None,
) -> UpstreamTaintMatch | None:
    """Search backwards 1..``max_hops`` hops from ``bundle.target_address`` for taint sources."""
    if max_hops < 1 or not bundle.transactions:
        return None

    entries = list(watchlist_entries) if watchlist_entries is not None else load_ofac_watchlist()
    chain_str = bundle.chain.value
    watchlist_by_norm: dict[str, WatchlistEntry] = {}
    for e in entries:
        if e.chain != chain_str:
            continue
        norm = normalize_watchlist_key(e.address)
        if norm not in watchlist_by_norm or e.source_kind == "official_ofac":
            watchlist_by_norm[norm] = e

    reverse_edges: dict[str, list[_UpstreamEdge]] = defaultdict(list)
    coinjoin_tx_by_recipient: dict[str, tuple[str, str]] = {}
    display_by_norm: dict[str, str] = {
        normalize_watchlist_key(bundle.target_address): bundle.target_address
    }

    for tx in bundle.transactions:
        if isinstance(tx, EvmTransfer):
            if tx.to_addr is None or tx.amount <= Decimal(0):
                continue
            r_norm = normalize_watchlist_key(tx.to_addr)
            s_norm = normalize_watchlist_key(tx.from_addr)
            display_by_norm.setdefault(r_norm, tx.to_addr)
            display_by_norm.setdefault(s_norm, tx.from_addr)
            if r_norm != s_norm:
                reverse_edges[r_norm].append(
                    _UpstreamEdge(
                        sender_norm=s_norm,
                        sender_display=tx.from_addr,
                        tx_hash=tx.tx_hash,
                        block_time=tx.block_time,
                    )
                )
        elif isinstance(tx, BtcTransaction):
            distinct_in = sorted({leg.address for leg in tx.inputs if leg.address is not None})
            nonzero_out = [leg.value_sat for leg in tx.outputs if leg.value_sat > 0]
            eq_max = Counter(nonzero_out).most_common(1)[0][1] if nonzero_out else 0
            is_coinjoin = len(distinct_in) >= 3 and eq_max >= 3

            for out_leg in tx.outputs:
                if out_leg.address is None or out_leg.value_sat <= 0:
                    continue
                r_norm = normalize_watchlist_key(out_leg.address)
                display_by_norm.setdefault(r_norm, out_leg.address)
                if is_coinjoin and distinct_in:
                    coinjoin_tx_by_recipient.setdefault(r_norm, (distinct_in[0], tx.tx_hash))
                for in_addr in distinct_in:
                    s_norm = normalize_watchlist_key(in_addr)
                    display_by_norm.setdefault(s_norm, in_addr)
                    if r_norm != s_norm:
                        reverse_edges[r_norm].append(
                            _UpstreamEdge(
                                sender_norm=s_norm,
                                sender_display=in_addr,
                                tx_hash=tx.tx_hash,
                                block_time=tx.block_time,
                            )
                        )

    target_norm = normalize_watchlist_key(bundle.target_address)

    # Queue state: (current_norm, hop_depth, latest_allowed_time, addr_chain_from_target, tx_chain)
    queue: deque[tuple[str, int, datetime | None, tuple[str, ...], tuple[str, ...]]] = deque(
        [(target_norm, 0, None, (bundle.target_address,), ())]
    )
    best_depth_seen: dict[str, int] = {target_norm: 0}

    while queue:
        curr_norm, depth, max_time, addr_path, tx_path = queue.popleft()
        if depth >= max_hops:
            continue

        # Check if curr_norm was directly funded by a suspected CoinJoin mixer tx
        if curr_norm in coinjoin_tx_by_recipient:
            cj_sender, cj_tx = coinjoin_tx_by_recipient[curr_norm]
            full_addrs = tuple(reversed((*addr_path, cj_sender)))
            full_txs = tuple(dedupe_preserve_order(reversed((*tx_path, cj_tx))))
            return UpstreamTaintMatch(
                hop_count=depth + 1,
                source_address=cj_sender,
                source_label="疑似 CoinJoin 多方等額混幣交易（啟發式）",
                path_addresses=full_addrs,
                path_tx_hashes=full_txs,
            )

        for edge in reverse_edges.get(curr_norm, ()):
            # Do not cycle back to target_address itself or previously visited path nodes.
            if edge.sender_norm == target_norm:
                continue
            # Upstream funding must not occur AFTER the downstream spend it supposedly funded.
            if max_time is not None and edge.block_time is not None and edge.block_time > max_time:
                continue

            next_depth = depth + 1
            next_addrs = (*addr_path, edge.sender_display)
            next_txs = (*tx_path, edge.tx_hash)

            matched_wl = watchlist_by_norm.get(edge.sender_norm)
            if matched_wl is not None:
                src_prefix = (
                    f"OFAC SDN ({matched_wl.program})"
                    if matched_wl.source_kind == "official_ofac"
                    else f"本機觀察清單 ({matched_wl.program})"
                )
                return UpstreamTaintMatch(
                    hop_count=next_depth,
                    source_address=edge.sender_display,
                    source_label=f"{src_prefix}：{matched_wl.designation}",
                    path_addresses=tuple(reversed(next_addrs)),
                    path_tx_hashes=tuple(dedupe_preserve_order(reversed(next_txs))),
                )

            prev_best = best_depth_seen.get(edge.sender_norm)
            if prev_best is None or next_depth < prev_best:
                best_depth_seen[edge.sender_norm] = next_depth
                next_max_time = edge.block_time if edge.block_time is not None else max_time
                queue.append((edge.sender_norm, next_depth, next_max_time, next_addrs, next_txs))

    return None


def _collect_target_asset_series(
    bundle: CaseBundle,
) -> dict[str, list[tuple[datetime, Decimal, str, list[str]]]]:
    """Collect ``(block_time, amount, tx_hash, involved_addrs)`` touching ``target_address``."""
    target_norm = normalize_watchlist_key(bundle.target_address)
    series: dict[str, list[tuple[datetime, Decimal, str, list[str]]]] = defaultdict(list)

    for tx in bundle.transactions:
        if tx.block_time is None:
            continue
        if isinstance(tx, EvmTransfer):
            if tx.amount <= Decimal(0):
                continue
            f_norm = normalize_watchlist_key(tx.from_addr)
            t_norm = normalize_watchlist_key(tx.to_addr) if tx.to_addr is not None else ""
            if f_norm != target_norm and t_norm != target_norm:
                continue
            addrs = [tx.from_addr] + ([tx.to_addr] if tx.to_addr is not None else [])
            series[tx.asset_symbol].append((tx.block_time, tx.amount, tx.tx_hash, addrs))
        elif isinstance(tx, BtcTransaction):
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
            touch_sat = Decimal(out_sat if in_sat == 0 else abs(in_sat - out_sat))
            if touch_sat <= Decimal(0):
                continue
            addrs = [leg.address for leg in [*tx.inputs, *tx.outputs] if leg.address is not None]
            series["BTC_SAT"].append((tx.block_time, touch_sat, tx.tx_hash, addrs))

    return series


def compute_asset_baselines(
    bundle: CaseBundle,
    *,
    baseline_days: int = 30,
    recent_window_hours: int = 24,
) -> list[AssetBaselineMetric]:
    """Compute 30-day historical baseline vs. newest-24h single-tx spike per asset."""
    series = _collect_target_asset_series(bundle)
    if not series:
        return []

    all_times = [item[0] for rows in series.values() for item in rows]
    ref_time = max(all_times)
    recent_cutoff = ref_time - timedelta(hours=recent_window_hours)
    baseline_start = recent_cutoff - timedelta(days=baseline_days)

    metrics: list[AssetBaselineMetric] = []
    for sym in sorted(series.keys()):
        rows = series[sym]
        baseline_vals = [amt for dt, amt, _h, _a in rows if baseline_start <= dt < recent_cutoff]
        recent_rows = [(amt, h) for dt, amt, h, _a in rows if recent_cutoff <= dt <= ref_time]
        if not recent_rows:
            continue
        max_recent_amt, max_recent_hash = max(recent_rows, key=lambda pair: (pair[0], pair[1]))
        if baseline_vals:
            avg = sum(baseline_vals, Decimal(0)) / Decimal(len(baseline_vals))
            ratio = _quant2(max_recent_amt / avg) if avg > Decimal(0) else None
        else:
            avg = Decimal(0)
            ratio = None

        metrics.append(
            AssetBaselineMetric(
                asset_symbol=sym,
                baseline_tx_count=len(baseline_vals),
                baseline_avg=_quant2(avg) if sym != "BTC_SAT" else avg.quantize(Decimal("1")),
                recent_max_amount=max_recent_amt,
                recent_max_tx_hash=max_recent_hash,
                spike_ratio=ratio,
            )
        )
    return metrics


def build_behavioral_radar_summary(
    bundle: CaseBundle,
    *,
    watchlist_entries: Sequence[WatchlistEntry] | None = None,
    max_taint_hops: int = 3,
) -> BehavioralRadarSummary:
    """Build a complete deterministic behavioral radar summary for UI presentation."""
    first_seen, newest_seen = resolve_target_first_seen_utc(bundle)
    age_hours: Decimal | None = None
    is_fresh = False
    if first_seen is not None and newest_seen is not None:
        age_sec = Decimal(max(0, int((newest_seen - first_seen).total_seconds())))
        age_hours = _quant2(age_sec / Decimal(3600))
        is_fresh = age_sec <= Decimal(24 * 3600)

    baselines = compute_asset_baselines(bundle)
    taint = trace_upstream_taint(
        bundle,
        max_hops=max_taint_hops,
        watchlist_entries=watchlist_entries,
    )
    return BehavioralRadarSummary(
        first_seen_utc=first_seen,
        newest_seen_utc=newest_seen,
        wallet_age_hours=age_hours,
        is_fresh_24h=is_fresh,
        asset_baselines=tuple(baselines),
        upstream_taint=taint,
    )


class BaselineSpikeTaintDetector:
    """Detect >=10x 30-day behavioral spikes with 1..3 hop upstream taint tracing."""

    name = "baseline_spike_taint"
    version = "0.1.0"

    def __init__(
        self,
        *,
        watchlist_entries: Sequence[WatchlistEntry] | None = None,
    ) -> None:
        self._watchlist_entries = (
            tuple(watchlist_entries) if watchlist_entries is not None else None
        )

    def _evaluate_spike_for_rule(
        self,
        bundle: CaseBundle,
        entry: RuleEntry,
    ) -> list[tuple[str, int, Decimal, Decimal, Decimal, list[str], list[str]]]:
        baseline_days = param_int(entry, "baseline_days", 30)
        recent_hours = param_int(entry, "recent_window_hours", 24)
        min_base_count = param_int(entry, "min_baseline_tx_count", 3)
        multiplier = param_decimal(entry, "spike_multiplier", "10")
        min_spike = (
            Decimal(param_int(entry, "min_spike_sat_btc", 500_000))
            if bundle.chain == Chain.BITCOIN
            else param_decimal(entry, "min_spike_amount_evm", "500")
        )

        series = _collect_target_asset_series(bundle)
        if not series:
            return []

        all_times = [item[0] for rows in series.values() for item in rows]
        ref_time = max(all_times)
        recent_cutoff = ref_time - timedelta(hours=recent_hours)
        baseline_start = recent_cutoff - timedelta(days=baseline_days)

        spikes: list[tuple[str, int, Decimal, Decimal, Decimal, list[str], list[str]]] = []
        for sym in sorted(series.keys()):
            rows = series[sym]
            base_rows = [r for r in rows if baseline_start <= r[0] < recent_cutoff]
            recent_rows = [r for r in rows if recent_cutoff <= r[0] <= ref_time]
            if len(base_rows) < min_base_count or not recent_rows:
                continue

            base_avg = sum((r[1] for r in base_rows), Decimal(0)) / Decimal(len(base_rows))
            if base_avg <= Decimal(0):
                continue

            spiking_recent = [
                r for r in recent_rows if r[1] >= min_spike and (r[1] / base_avg) >= multiplier
            ]
            if not spiking_recent:
                continue

            peak_row = max(spiking_recent, key=lambda r: (r[1], r[2]))
            ratio = _quant2(peak_row[1] / base_avg)
            spike_hashes = dedupe_preserve_order(r[2] for r in spiking_recent)
            spike_addrs = dedupe_preserve_order(
                [bundle.target_address, *(addr for r in spiking_recent for addr in r[3])]
            )
            spikes.append(
                (
                    sym,
                    len(base_rows),
                    _quant2(base_avg),
                    peak_row[1],
                    ratio,
                    spike_hashes,
                    spike_addrs,
                )
            )
        return spikes

    def _detect_dormant_activation(
        self,
        bundle: CaseBundle,
        entry: RuleEntry,
    ) -> list[Finding]:
        dormant_days = param_int(entry, "dormant_days", 0)
        if dormant_days <= 0:
            return []
        min_spike = (
            Decimal(param_int(entry, "min_spike_sat_btc", 500_000))
            if bundle.chain == Chain.BITCOIN
            else param_decimal(entry, "min_spike_amount_evm", "500")
        )
        series = _collect_target_asset_series(bundle)
        if not series:
            return []

        min_gap_seconds = dormant_days * 86_400
        findings: list[Finding] = []
        for sym in sorted(series.keys()):
            rows = sorted(series[sym], key=lambda r: (r[0], r[2]))
            if len(rows) < 2:
                continue
            best_gap = 0
            best_row: tuple[datetime, Decimal, str, list[str]] | None = None
            for idx in range(1, len(rows)):
                prev_dt = rows[idx - 1][0]
                curr_dt, curr_amt, curr_hash, curr_addrs = rows[idx]
                gap_s = int((curr_dt - prev_dt).total_seconds())
                if gap_s >= min_gap_seconds and curr_amt >= min_spike and gap_s > best_gap:
                    best_gap = gap_s
                    best_row = (curr_dt, curr_amt, curr_hash, curr_addrs)
            if best_row is None:
                continue
            _, wake_amt, wake_hash, wake_addrs = best_row
            findings.append(
                Finding(
                    pattern="baseline_spike",
                    tx_hashes=[wake_hash],
                    addresses=dedupe_preserve_order([bundle.target_address, *wake_addrs]),
                    params={
                        "asset": sym,
                        "spike_mode": "dormant_activation",
                        "dormant_days": best_gap // 86_400,
                        "spike_amount": format_decimal(wake_amt),
                    },
                    score_contribution=entry.score_weight,
                    rule_version=self.version,
                    provisional=entry.provisional,
                )
            )
        return findings

    def detect(self, bundle: CaseBundle, cfg: RuleConfig) -> list[Finding]:
        taint_entry = get_enabled_rule(cfg, "baseline_spike_taint")
        spike_entry = get_enabled_rule(cfg, "baseline_spike")
        primary_entry = taint_entry if taint_entry is not None else spike_entry
        if primary_entry is None:
            return []

        spikes = self._evaluate_spike_for_rule(bundle, primary_entry)
        if not spikes:
            dormant_entry = spike_entry if spike_entry is not None else primary_entry
            return self._detect_dormant_activation(bundle, dormant_entry)

        max_hops = param_int(taint_entry, "max_taint_hops", 3) if taint_entry is not None else 0
        taint_match = (
            trace_upstream_taint(
                bundle,
                max_hops=max_hops,
                watchlist_entries=self._watchlist_entries,
            )
            if taint_entry is not None
            else None
        )

        findings: list[Finding] = []
        for sym, base_cnt, base_avg, peak_amt, ratio, s_hashes, s_addrs in spikes:
            if taint_match is not None and taint_entry is not None:
                merged_hashes = dedupe_preserve_order([*taint_match.path_tx_hashes, *s_hashes])
                merged_addrs = dedupe_preserve_order([*taint_match.path_addresses, *s_addrs])
                findings.append(
                    Finding(
                        pattern="baseline_spike_taint",
                        tx_hashes=merged_hashes,
                        addresses=merged_addrs,
                        params={
                            "asset": sym,
                            "baseline_tx_count": base_cnt,
                            "baseline_avg_amount": format_decimal(base_avg),
                            "spike_amount": format_decimal(peak_amt),
                            "spike_ratio": format_decimal(ratio),
                            "taint_hops": taint_match.hop_count,
                            "taint_source_address": taint_match.source_address,
                            "taint_source_label": taint_match.source_label,
                        },
                        score_contribution=taint_entry.score_weight,
                        rule_version=self.version,
                        provisional=taint_entry.provisional,
                    )
                )
            elif spike_entry is not None:
                findings.append(
                    Finding(
                        pattern="baseline_spike",
                        tx_hashes=s_hashes,
                        addresses=s_addrs,
                        params={
                            "asset": sym,
                            "baseline_tx_count": base_cnt,
                            "baseline_avg_amount": format_decimal(base_avg),
                            "spike_amount": format_decimal(peak_amt),
                            "spike_ratio": format_decimal(ratio),
                        },
                        score_contribution=spike_entry.score_weight,
                        rule_version=self.version,
                        provisional=spike_entry.provisional,
                    )
                )

        return findings
