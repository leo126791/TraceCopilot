"""Pure presentation view-models for timeline burst charts, multi-dimensional
transaction filtering, and forensic analytics tables.

Strictly adheres to presentation guardrails:
- Uses ``Decimal`` exclusively for monetary amounts (zero ``float`` on money).
- Formats all timestamps in ``Asia/Taipei`` (UTC+8).
- Uses neutral, non-accusatory compliance language.
"""

from __future__ import annotations

import re
import unicodedata
from collections import defaultdict
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime
from decimal import Decimal, InvalidOperation
from typing import Literal
from zoneinfo import ZoneInfo

from tracecopilot.domain import BtcTransaction, CaseBundle, Chain, EvmTransfer
from tracecopilot.pipeline import (
    AddressTag,
    ArtifactDigest,
    BehavioralRadarSummary,
    BtcHeuristicCluster,
    DustPoisonAlert,
    FlowShareItem,
    SuspectedCoinJoinTx,
    WatchlistEntry,
    WatchlistHit,
    make_tx_filter_key,
    normalize_tag_key,
    normalize_watchlist_key,
)

_TAIPEI_TZ = ZoneInfo("Asia/Taipei")
_SAFE_SYMBOL_RE = re.compile(r"[A-Za-z0-9 ._\-]{1,32}")
_INVALID_ASSET_PLACEHOLDER = "<invalid-token-name>"

DirectionFilter = Literal["all", "inbound", "outbound", "other"]
TimelineGranularity = Literal["auto", "15m", "1h", "1d"]

ALERT_TYPE_LABELS: dict[str, str] = {
    "zero_value_transfer": "零元移轉雜訊",
    "address_poisoning_lookalike": "疑似首尾同碼投毒",
    "micro_dust_transfer": "極小額粉塵移轉",
}


@dataclass(frozen=True)
class TimelineView:
    """Aggregated UTC+8 timeline burst data for chart and exact ``Decimal`` table rendering."""

    granularity_used: str
    granularity_label: str
    asset_label: str
    chart_rows: tuple[dict[str, str | int], ...]
    table_rows: tuple[dict[str, str | int], ...]
    peak_bucket: str
    peak_tx_count: int
    unconfirmed_count: int


def _safe_sym(raw: str) -> str:
    normalized = unicodedata.normalize("NFKC", raw.strip())
    return normalized if _SAFE_SYMBOL_RE.fullmatch(normalized) else _INVALID_ASSET_PLACEHOLDER


def _fmt_addr_tag(
    address: str,
    user_tags: Mapping[str, AddressTag] | None,
) -> str:
    if not user_tags:
        return address
    tag = user_tags.get(normalize_tag_key(address))
    return f"[{tag.label}] {address}" if tag is not None else address


def list_case_assets(bundle: CaseBundle) -> list[str]:
    """Return sorted distinct asset symbols appearing in ``bundle``."""
    if bundle.chain == Chain.BITCOIN:
        return ["BTC (sat)"]
    symbols = {
        _safe_sym(tx.asset_symbol) for tx in bundle.transactions if isinstance(tx, EvmTransfer)
    }
    return sorted(symbols)


def classify_tx_direction(
    tx: EvmTransfer | BtcTransaction,
    target_address: str,
) -> Literal["inbound", "outbound", "other"]:
    """Classify a transaction relative to ``target_address``."""
    target_norm = normalize_watchlist_key(target_address)
    if isinstance(tx, EvmTransfer):
        f_norm = normalize_watchlist_key(tx.from_addr)
        t_norm = normalize_watchlist_key(tx.to_addr) if tx.to_addr is not None else ""
        if t_norm == target_norm and f_norm != target_norm:
            return "inbound"
        if f_norm == target_norm and t_norm != target_norm:
            return "outbound"
        return "other"

    has_in = any(
        leg.address is not None and normalize_watchlist_key(leg.address) == target_norm
        for leg in tx.inputs
    )
    has_out = any(
        leg.address is not None and normalize_watchlist_key(leg.address) == target_norm
        for leg in tx.outputs
    )
    if has_out and not has_in:
        return "inbound"
    if has_in:
        return "outbound"
    return "other"


def tx_primary_amount(tx: EvmTransfer | BtcTransaction) -> Decimal:
    """Return exact ``Decimal`` transfer value (token/ETH units for EVM, total output sat for BTC)."""
    if isinstance(tx, EvmTransfer):
        return tx.amount
    return sum((Decimal(leg.value_sat) for leg in tx.outputs), Decimal(0))


def parse_min_amount_input(raw: str) -> Decimal:
    """Parse user-entered minimum ``Decimal`` threshold without ``float``."""
    stripped = raw.strip()
    if not stripped:
        return Decimal(0)
    try:
        val = Decimal(stripped)
    except InvalidOperation as exc:
        msg = "最低金額門檻須為有效之非負十進位數字（例如 0 或 100.5）。"
        raise ValueError(msg) from exc
    if not val.is_finite() or val < Decimal(0):
        msg = "最低金額門檻不得小於 0。"
        raise ValueError(msg)
    return val


def filter_case_transactions(
    bundle: CaseBundle,
    *,
    selected_assets: Sequence[str] | None = None,
    direction: DirectionFilter = "all",
    min_amount: Decimal = Decimal(0),
    hide_noisy: bool = False,
    noisy_tx_keys: frozenset[str] = frozenset(),
) -> list[EvmTransfer | BtcTransaction]:
    """Filter ``bundle.transactions`` deterministically by asset, direction, amount, and noise."""
    allowed_assets = (
        set(selected_assets) if selected_assets is not None else set(list_case_assets(bundle))
    )
    filtered: list[EvmTransfer | BtcTransaction] = []

    for tx in bundle.transactions:
        sym = _safe_sym(tx.asset_symbol) if isinstance(tx, EvmTransfer) else "BTC (sat)"
        if allowed_assets and sym not in allowed_assets:
            continue
        if hide_noisy and make_tx_filter_key(tx) in noisy_tx_keys:
            continue
        tx_dir = classify_tx_direction(tx, bundle.target_address)
        if direction != "all" and tx_dir != direction:
            continue
        if tx_primary_amount(tx) < min_amount:
            continue
        filtered.append(tx)

    return filtered


def _choose_granularity(
    timestamps_utc: Sequence[datetime],
    requested: TimelineGranularity,
) -> tuple[Literal["15m", "1h", "1d"], str]:
    labels: dict[Literal["15m", "1h", "1d"], str] = {
        "15m": "每 15 分鐘區間（UTC+8）",
        "1h": "每小時區間（UTC+8）",
        "1d": "每日區間（UTC+8）",
    }
    if requested != "auto":
        return requested, labels[requested]
    if len(timestamps_utc) < 2:
        return "1h", labels["1h"]
    span_seconds = (max(timestamps_utc) - min(timestamps_utc)).total_seconds()
    if span_seconds <= 6 * 3600:
        return "15m", labels["15m"]
    if span_seconds <= 72 * 3600:
        return "1h", labels["1h"]
    return "1d", labels["1d"]


def _bucket_label_taipei(dt: datetime, mode: Literal["15m", "1h", "1d"]) -> str:
    local = dt.astimezone(_TAIPEI_TZ)
    if mode == "15m":
        minute_floor = (local.minute // 15) * 15
        return local.replace(minute=minute_floor, second=0, microsecond=0).strftime("%m-%d %H:%M")
    if mode == "1h":
        return local.replace(minute=0, second=0, microsecond=0).strftime("%m-%d %H:00")
    return local.strftime("%Y-%m-%d")


def build_timeline_view(
    bundle: CaseBundle,
    transactions: Sequence[EvmTransfer | BtcTransaction] | None = None,
    *,
    granularity: TimelineGranularity = "auto",
    focus_asset: str | None = None,
) -> TimelineView:
    """Aggregate transactions into UTC+8 burst buckets for ``st.bar_chart`` and table display."""
    tx_seq = list(transactions) if transactions is not None else list(bundle.transactions)
    assets = list_case_assets(bundle)
    chosen_asset = (
        focus_asset if focus_asset and focus_asset in assets else (assets[0] if assets else "-")
    )

    confirmed_times = [tx.block_time for tx in tx_seq if tx.block_time is not None]
    unconfirmed_count = sum(1 for tx in tx_seq if tx.block_time is None)
    mode, mode_label = _choose_granularity(confirmed_times, granularity)

    in_counts: dict[str, int] = defaultdict(int)
    out_counts: dict[str, int] = defaultdict(int)
    other_counts: dict[str, int] = defaultdict(int)
    in_amounts: dict[str, Decimal] = defaultdict(lambda: Decimal(0))
    out_amounts: dict[str, Decimal] = defaultdict(lambda: Decimal(0))

    target_norm = normalize_watchlist_key(bundle.target_address)
    for tx in tx_seq:
        if tx.block_time is None:
            continue
        b_key = _bucket_label_taipei(tx.block_time, mode)
        tx_dir = classify_tx_direction(tx, bundle.target_address)
        if tx_dir == "inbound":
            in_counts[b_key] += 1
        elif tx_dir == "outbound":
            out_counts[b_key] += 1
        else:
            other_counts[b_key] += 1

        if isinstance(tx, EvmTransfer):
            if _safe_sym(tx.asset_symbol) == chosen_asset:
                if tx_dir == "inbound":
                    in_amounts[b_key] += tx.amount
                elif tx_dir == "outbound":
                    out_amounts[b_key] += tx.amount
        else:
            in_sat = sum(
                Decimal(leg.value_sat)
                for leg in tx.inputs
                if leg.address is not None and normalize_watchlist_key(leg.address) == target_norm
            )
            out_sat = sum(
                Decimal(leg.value_sat)
                for leg in tx.outputs
                if leg.address is not None and normalize_watchlist_key(leg.address) == target_norm
            )
            if out_sat > Decimal(0) and in_sat == Decimal(0):
                in_amounts[b_key] += out_sat
            elif in_sat > Decimal(0):
                out_amounts[b_key] += max(Decimal(0), in_sat - out_sat)

    ordered_buckets = sorted(set(in_counts) | set(out_counts) | set(other_counts))
    chart_rows: list[dict[str, str | int]] = []
    table_rows: list[dict[str, str | int]] = []
    peak_bucket = "無區塊時間紀錄"
    peak_tx_count = 0

    for b_key in ordered_buckets:
        ic = in_counts[b_key]
        oc = out_counts[b_key]
        otc = other_counts[b_key]
        tot = ic + oc + otc
        if tot > peak_tx_count:
            peak_tx_count = tot
            peak_bucket = b_key

        chart_rows.append(
            {
                "時段（UTC+8）": b_key,
                "轉入筆數": ic,
                "轉出筆數": oc,
                "周邊筆數": otc,
            }
        )
        in_amt = in_amounts[b_key]
        out_amt = out_amounts[b_key]
        table_rows.append(
            {
                "時段（UTC+8）": b_key,
                "總交易筆數": tot,
                "轉入筆數": ic,
                "轉出筆數": oc,
                f"{chosen_asset} 轉入總額": str(in_amt),
                f"{chosen_asset} 轉出總額": str(out_amt),
                f"{chosen_asset} 淨流量": str(in_amt - out_amt),
            }
        )

    return TimelineView(
        granularity_used=mode,
        granularity_label=mode_label,
        asset_label=chosen_asset,
        chart_rows=tuple(chart_rows),
        table_rows=tuple(table_rows),
        peak_bucket=peak_bucket,
        peak_tx_count=peak_tx_count,
        unconfirmed_count=unconfirmed_count,
    )


def build_watchlist_hit_rows(
    hits: Sequence[WatchlistHit],
    *,
    user_tags: Mapping[str, AddressTag] | None = None,
) -> list[dict[str, str]]:
    """Format offline sanctions/watchlist hits into neutral compliance display rows."""
    return [
        {
            "命中地址": _fmt_addr_tag(h.address, user_tags),
            "案件角色": h.role,
            "清單來源": (
                "美國財政部 OFAC SDN 公開清單"
                if h.entry.source_kind == "official_ofac"
                else "本機自訂觀察清單"
            ),
            "制裁計畫／代號": h.entry.program,
            "公告／匯入日期": h.entry.published_date or "-",
            "涉入交易數": str(len(h.tx_hashes)),
            "複核說明": h.review_note_zh,
        }
        for h in hits
    ]


def build_custom_watchlist_rows(entries: Sequence[WatchlistEntry]) -> list[dict[str, str]]:
    """Format local analyst-managed watchlist entries for display."""
    return [
        {
            "鏈別": e.chain,
            "觀察地址": e.address,
            "清單代號": e.program,
            "備註說明": e.designation,
            "匯入日期": e.published_date or "-",
        }
        for e in entries
    ]


def build_dust_poison_rows(alerts: Sequence[DustPoisonAlert]) -> list[dict[str, str]]:
    """Format zero-value, micro-dust, and lookalike address poisoning alerts."""
    return [
        {
            "雜訊類型": ALERT_TYPE_LABELS.get(a.alert_type, a.alert_type),
            "可疑／關聯地址": a.suspect_address,
            "疑似模仿目標地址": a.mimicked_address or "-",
            "涉及金額": a.amount_display,
            "佐證交易數": str(len(a.tx_hashes)),
            "狀態": "暫定閾值（PROVISIONAL）" if a.provisional else "已確認",
            "提示說明": a.summary_zh,
        }
        for a in alerts
    ]


def build_flow_share_rows(
    shares: Sequence[FlowShareItem],
    *,
    user_tags: Mapping[str, AddressTag] | None = None,
    include_via: bool = False,
) -> list[dict[str, str]]:
    """Format proportional ``Decimal`` flow share items into flat table rows."""
    rows: list[dict[str, str]] = []
    for s in shares:
        row: dict[str, str] = {
            "對手地址": _fmt_addr_tag(s.counterparty, user_tags),
        }
        if include_via:
            row["經由中繼地址（第 1 跳）"] = _fmt_addr_tag(s.via_address or "-", user_tags)
        row.update(
            {
                "幣別": _safe_sym(s.asset_symbol)
                if s.asset_symbol != "BTC (sat)"
                else s.asset_symbol,
                "分攤／移轉金額": str(s.amount),
                "母體總額": str(s.total_pool),
                "比例佔比": f"{s.share_pct}%",
                "交易筆數": str(s.tx_count),
                "代表 TxHash": ", ".join(s.sample_tx_hashes[:3]),
                "推導方法": s.method_label,
            }
        )
        rows.append(row)
    return rows


def build_btc_cluster_rows(
    clusters: Sequence[BtcHeuristicCluster],
    *,
    user_tags: Mapping[str, AddressTag] | None = None,
) -> list[dict[str, str]]:
    """Format CoinJoin-guarded Bitcoin co-spend heuristic clusters."""
    return [
        {
            "聚類編號": c.cluster_id,
            "涵蓋目標地址": "是" if c.includes_target else "否",
            "群組地址數": str(len(c.addresses)),
            "群組地址清單": "；".join(_fmt_addr_tag(a, user_tags) for a in c.addresses),
            "共同簽章佐證 TxHash": ", ".join(c.tx_hashes[:4]),
            "狀態": "暫定規則（PROVISIONAL）" if c.provisional else "已確認",
            "推導依據": c.derivation_method,
        }
        for c in clusters
    ]


def build_coinjoin_rows(coinjoins: Sequence[SuspectedCoinJoinTx]) -> list[dict[str, str]]:
    """Format suspected CoinJoin transactions excluded from BTC clustering."""
    return [
        {
            "TxHash": cj.tx_hash,
            "不同輸入地址數": str(cj.distinct_input_count),
            "等額輸出筆數": str(cj.equal_output_count),
            "等額輸出面額": f"{cj.equal_output_sat} sat",
            "處理說明": cj.note_zh,
        }
        for cj in coinjoins
    ]


def build_digest_rows(digests: Sequence[ArtifactDigest]) -> list[dict[str, str | int]]:
    """Format cryptographic SHA-256 manifest digests into table rows."""
    return [
        {
            "檔案名稱": d.filename,
            "內容說明": d.description,
            "檔案大小（Bytes）": d.size_bytes,
            "SHA-256 校驗值": d.sha256,
        }
        for d in digests
    ]


def format_wallet_age_summary(radar: BehavioralRadarSummary) -> str:
    """Format verified wallet first-seen timestamp (UTC+8) and active age window."""
    if radar.first_seen_utc is None or radar.wallet_age_hours is None:
        return "錢包首筆交易時間：未完整涵蓋（分頁截斷且無首筆查證紀錄，不判定為新錢包）"
    first_taipei = radar.first_seen_utc.astimezone(_TAIPEI_TZ).strftime("%Y-%m-%d %H:%M:%S UTC+8")
    badge = "屬於 <= 24 小時新活動錢包" if radar.is_fresh_24h else "超過 24 小時歷史錢包"
    return f"錢包首筆交易時間：{first_taipei} ｜ 觀測活躍跨度：{radar.wallet_age_hours} 小時（{badge}）"


def build_behavioral_baseline_rows(
    radar: BehavioralRadarSummary,
) -> list[dict[str, str]]:
    """Format 30-day historical baseline vs. newest-24h spike table rows."""
    rows: list[dict[str, str]] = []
    for m in radar.asset_baselines:
        sym_disp = "BTC (sat)" if m.asset_symbol == "BTC_SAT" else _safe_sym(m.asset_symbol)
        ratio_disp = f"{m.spike_ratio} 倍" if m.spike_ratio is not None else "無過去 30 日歷史基準"
        rows.append(
            {
                "幣別": sym_disp,
                "過去 30 日基準筆數": str(m.baseline_tx_count),
                "過去 30 日平均單筆金額": str(m.baseline_avg),
                "近 24 小時最大單筆金額": str(m.recent_max_amount),
                "單筆暴增倍數": ratio_disp,
                "峰值交易 TxHash": m.recent_max_tx_hash,
            }
        )
    return rows
