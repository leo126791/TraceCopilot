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

from tracecopilot.domain import BtcTransaction, CaseBundle, Chain, EvmTransfer, Finding
from tracecopilot.pipeline import (
    AddressTag,
    ArtifactDigest,
    BehavioralRadarSummary,
    BridgeContractEntry,
    BridgeInteractionAlert,
    BtcHeuristicCluster,
    DustPoisonAlert,
    EvmChainProbeHit,
    FlowShareItem,
    ForensicsAnalysis,
    GasSeedingAlert,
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

_CTRL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f]+")
_HEX64_RE = re.compile(r"(?:0[xX])?([0-9a-fA-F]{64})")

TRACKED_ASSET_OPTIONS: dict[str, str] = {
    "全部幣種（自動偵測）": "ALL",
    "USDT（泰達幣）": "USDT",
    "USDC（USD Coin）": "USDC",
    "ETH（以太幣）": "ETH",
    "BTC（比特幣）": "BTC (sat)",
    "DAI（穩定幣）": "DAI",
    "POL（Polygon 原生幣）": "POL",
    "BNB（BNB Chain 原生幣）": "BNB",
}


@dataclass(frozen=True)
class IntakeMetadata:
    """Analyst intake fields persisted in ``Coverage.notes``."""

    case_note: str = ""
    anchor_tx_hash: str = ""
    tracked_asset: str = ""


@dataclass(frozen=True)
class AnchorTxStatus:
    """Deterministic lookup result of the analyst-supplied anchor transaction hash."""

    anchor_tx_hash: str
    found: bool
    anchor_time_utc: datetime | None
    anchor_time_taipei: str
    amount_summary: str
    post_anchor_tx_count: int


def sanitize_case_note(raw: str, max_len: int = 160) -> str:
    """Strip control characters and cap length of free-text case notes."""
    return _CTRL_CHARS_RE.sub(" ", raw).strip()[:max_len]


def validate_optional_tx_hash(raw: str, chain: Chain) -> str:
    """Validate an optional anchor TxHash; return canonical form or ``""`` when blank."""
    stripped = raw.strip()
    if not stripped:
        return ""
    msg = "起始交易雜湊值格式無效：請輸入合法的 64 位十六進位 TxHash（EVM 為 0x 開頭共 66 字元），或留空查詢整個錢包。"
    match = _HEX64_RE.fullmatch(stripped)
    if match is None:
        raise ValueError(msg)
    has_prefix = stripped[:2].lower() == "0x"
    if chain == Chain.BITCOIN:
        if has_prefix:
            raise ValueError(msg)
        return match.group(1).lower()
    return "0x" + match.group(1).lower()


def build_intake_notes(
    *,
    case_note: str = "",
    anchor_tx_hash: str = "",
    tracked_asset: str = "",
) -> list[str]:
    """Build structured intake notes to be prepended onto ``Coverage.notes``."""
    notes: list[str] = []
    clean_note = sanitize_case_note(case_note)
    if clean_note:
        notes.append(f"case_note={clean_note}")
    clean_hash = sanitize_case_note(anchor_tx_hash, 80)
    if clean_hash:
        notes.append(f"anchor_tx_hash={clean_hash}")
    clean_asset = sanitize_case_note(tracked_asset, 32)
    if clean_asset and clean_asset != "ALL":
        notes.append(f"tracked_asset={clean_asset}")
    return notes


def parse_intake_notes(notes: Sequence[str]) -> IntakeMetadata:
    """Extract analyst intake fields from ``Coverage.notes``."""
    case_note = ""
    anchor = ""
    asset = ""
    for note in notes:
        if note.startswith("case_note=") and not case_note:
            case_note = note[len("case_note=") :].strip()
        elif note.startswith("anchor_tx_hash=") and not anchor:
            anchor = note[len("anchor_tx_hash=") :].strip()
        elif note.startswith("tracked_asset=") and not asset:
            asset = note[len("tracked_asset=") :].strip()
    return IntakeMetadata(case_note=case_note, anchor_tx_hash=anchor, tracked_asset=asset)


def evaluate_anchor_tx(bundle: CaseBundle, anchor_tx_hash: str) -> AnchorTxStatus | None:
    """Locate ``anchor_tx_hash`` within ``bundle`` and count subsequent transactions."""
    wanted = anchor_tx_hash.strip().lower()
    if not wanted:
        return None
    matched: EvmTransfer | BtcTransaction | None = None
    for tx in bundle.transactions:
        if tx.tx_hash.lower() == wanted:
            matched = tx
            break
    if matched is None:
        return AnchorTxStatus(
            anchor_tx_hash=wanted,
            found=False,
            anchor_time_utc=None,
            anchor_time_taipei="-",
            amount_summary="-",
            post_anchor_tx_count=0,
        )
    matched_time = matched.block_time
    if isinstance(matched, EvmTransfer):
        amount_summary = f"{matched.amount} {_safe_sym(matched.asset_symbol)}"
    else:
        amount_summary = f"{tx_primary_amount(matched)} sat"
    if matched_time is None:
        post_count = 1
        taipei = "未確認（無區塊時間）"
    else:
        post_count = sum(
            1
            for t in bundle.transactions
            if t.block_time is not None and t.block_time >= matched_time
        )
        taipei = matched_time.astimezone(_TAIPEI_TZ).strftime("%Y-%m-%d %H:%M:%S UTC+8")
    return AnchorTxStatus(
        anchor_tx_hash=wanted,
        found=True,
        anchor_time_utc=matched_time,
        anchor_time_taipei=taipei,
        amount_summary=amount_summary,
        post_anchor_tx_count=post_count,
    )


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
    hide_zero_value: bool = False,
    hide_noisy: bool = False,
    noisy_tx_keys: frozenset[str] = frozenset(),
    after_utc: datetime | None = None,
) -> list[EvmTransfer | BtcTransaction]:
    """Filter ``bundle.transactions`` deterministically by asset, direction, amount, and noise."""
    allowed_assets = (
        set(selected_assets) if selected_assets is not None else set(list_case_assets(bundle))
    )
    filtered: list[EvmTransfer | BtcTransaction] = []

    for tx in bundle.transactions:
        if hide_zero_value and tx_primary_amount(tx) <= Decimal(0):
            continue
        if after_utc is not None and (tx.block_time is None or tx.block_time < after_utc):
            continue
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


_PATTERN_MOTIVATION_GUIDE: dict[str, tuple[str, str, str]] = {
    "rapid_aggregation": (
        "疑似多來源快速歸集（Rapid Aggregation）",
        "短時間內多個不同外部地址將穩定幣／資產匯入同一地址，常見於收款水房將分散入金集中歸攏以便後續統一調度（亦須排除商戶或活動收款）。",
        "核對各入金來源是否具共同被害通報背景或集中於特定時段。",
    ),
    "fresh_wallet_throughput": (
        "疑似零歷史新錢包＋大額吞吐（Fresh Burner Wallet）",
        "創立未滿 24 小時之全新錢包無過往正常使用紀錄即承接大額穩定幣或主幣，常見於一次性免洗轉運節點以降低舊地址歷史關聯暴露。",
        "查驗首筆礦工費（Gas）來源地址與下一層收款端去向。",
    ),
    "pass_through": (
        "疑似極速快進快出（Pass-Through）",
        "收款後數分鐘內幾乎全額轉出、留存餘額極低；實務上常見於搶在報案通報、交易所風控或穩定幣發行商（如 USDT／USDC 合約黑名單）凍結前迅速轉移資產控制權。",
        "計算停留秒數與轉出比例，優先追蹤大額比例流向之下一跳地址。",
    ),
    "smurfing": (
        "疑似多路拆分打散（Smurfing）",
        "於短時間窗口內將資金拆分為多筆相近金額轉往多個新地址，用以打亂單筆金額特徵、規避單筆監控門檻並墊高人工追蹤成本。",
        "檢視各拆分接收地址後續是否在交易所入金端或混幣池重新匯合。",
    ),
    "peel_chain": (
        "疑似連續剝離鏈移轉（Peel Chain）",
        "大額資金沿多跳鏈式前進，每一跳剝離小部分金額至旁支地址、主幹找零持續往後轉移（常見於分批出金或自動化批次付款）。",
        "區分交易所熱錢包正常批次找零與異常多跳隱匿分流。",
    ),
    "baseline_spike_taint": (
        "疑似 30 日基準線突變＋多層上游混幣／高風險污點",
        "長期小額固定往來之錢包（疑似養號或休眠帳戶）突然單筆暴增逾 10 倍，且上游 2～3 層溯源涉及混幣池或公開制裁／觀察地址。",
        "檢視上游污染路徑各跳時間序與客戶近期交易目的合理性（EDD）。",
    ),
    "baseline_spike": (
        "疑似 30 日行為基準線單筆暴增",
        "近期單筆金額較過去 30 日歷史均額暴增 10 倍以上，顯示錢包使用型態發生顯著改變。",
        "確認大額資金來源性質及是否與既有業務背景相符。",
    ),
}


def build_gas_seeding_rows(
    alerts: Sequence[GasSeedingAlert],
    *,
    user_tags: Mapping[str, AddressTag] | None = None,
) -> list[dict[str, str]]:
    """Format heuristic Gas-Fee Seeding (mother gas-station wallet) alerts for UI display."""
    return [
        {
            "疑似手續費供應源（Gas Station）": _fmt_addr_tag(a.gas_provider, user_tags),
            "受資助轉帳地址": _fmt_addr_tag(a.funded_wallet, user_tags),
            "打入礦工費": a.gas_amount_display,
            "後續轉出代幣總額": a.token_amount_display,
            "間隔秒數": f"{a.delay_seconds} 秒",
            "礦工費 TxHash": a.gas_tx_hash,
            "狀態": "暫定啟發式（PROVISIONAL）" if a.provisional else "已確認",
            "成因說明": a.summary_zh,
        }
        for a in alerts
    ]


def build_flow_motivation_rows(
    findings: Sequence[Finding],
    forensics: ForensicsAnalysis,
) -> list[dict[str, str]]:
    """Build plain-language 'Why funds move this way' educational & review guide rows."""
    rows: list[dict[str, str]] = []
    seen: set[str] = set()

    for f in findings:
        if f.pattern in seen or f.pattern not in _PATTERN_MOTIVATION_GUIDE:
            continue
        seen.add(f.pattern)
        title, reason_zh, review_zh = _PATTERN_MOTIVATION_GUIDE[f.pattern]
        rows.append(
            {
                "觸發特徵": title,
                "為什麼金流會這樣走？（常見實務成因解讀）": reason_zh,
                "專責人員複核重點": review_zh,
            }
        )

    if forensics.gas_seeding_alerts:
        rows.append(
            {
                "觸發特徵": "疑似手續費母錢包打氣（Gas-Fee Seeding）",
                "為什麼金流會這樣走？（常見實務成因解讀）": (
                    "新創免洗錢包雖收到 USDT／USDC，但因缺乏原生主鏈幣無法支付合約轉帳手續費，"
                    "故常由同一組「手續費供應母錢包」先打入小額 ETH／POL（或如實務常見於 Tron 鏈由母錢包派發 TRX 手續費與能量）後立即轉走穩定幣；"
                    "追蹤該手續費來源往往能串聯同一水房控制之其他免洗錢包。"
                ),
                "專責人員複核重點": "檢視該手續費供應地址是否同時資助本案其他中繼或拆分錢包（共源線索）。",
            }
        )

    if forensics.watchlist_hits:
        rows.append(
            {
                "觸發特徵": "離線公開制裁／混幣服務清單命中",
                "為什麼金流會這樣走？（常見實務成因解讀）": (
                    "資金轉入混幣器（如 Tornado Cash／Sinbad）係利用智能合約大額資金池混合多方存取款，"
                    "企圖切斷鏈上確定性『輸入→輸出』一對一追蹤鏈條。"
                ),
                "專責人員複核重點": "核對涉入公開清單之角色（目標地址本身或上下游對手）、轉入金額佔比與時間序。",
            }
        )

    if forensics.bridge_alerts:
        rows.append(
            {
                "觸發特徵": "公開跨鏈橋合約互動（疑似跨鏈轉移）",
                "為什麼金流會這樣走？（常見實務成因解讀）": (
                    "資金打入或源自跨鏈橋合約（如 Polygon／Arbitrum／Linea／Scroll／Ronin Bridge），"
                    "係將資產於原鏈鎖定／銷毀並於另一條公鏈鑄造／釋放，實務上常見於切斷單鏈金流追蹤視角或轉往低手續費 L2 分流。"
                ),
                "專責人員複核重點": "執行『EVM 同地址多鏈快篩』確認同一 0x 地址是否於對端鏈收款，或核對橋接合約交易時間與金額。",
            }
        )

    return rows


_BRIDGE_DIRECTION_ZH: dict[str, str] = {
    "outbound_deposit": "轉出至跨鏈橋（疑似跨鏈出金）",
    "inbound_release": "自跨鏈橋轉入（疑似跨鏈入金）",
    "hop_interaction": "上下游關聯節點與跨鏈橋互動",
}


def build_bridge_alert_rows(
    alerts: Sequence[BridgeInteractionAlert],
    *,
    user_tags: Mapping[str, AddressTag] | None = None,
) -> list[dict[str, str]]:
    """Format offline official cross-chain bridge interaction alerts for UI display."""
    return [
        {
            "跨鏈橋協定": f"{a.protocol_name} ({a.contract_role})",
            "互動方向": _BRIDGE_DIRECTION_ZH.get(a.direction, a.direction),
            "對端目標網路提示": a.peer_network,
            "合計金額": a.amount_display,
            "涉及筆數": str(a.tx_count),
            "跨鏈橋合約地址": _fmt_addr_tag(a.bridge_address, user_tags),
            "代表 TxHash": ", ".join(a.tx_hashes[:3]),
            "複核提示": a.summary_zh,
        }
        for a in alerts
    ]


def build_bridge_catalog_rows(
    entries: Sequence[BridgeContractEntry],
) -> list[dict[str, str]]:
    """Format documented official bridge contract catalog entries for UI inspection."""
    return [
        {
            "所屬 Chain ID": str(e.chain_id),
            "跨鏈橋協定": e.protocol_name,
            "合約角色": e.contract_role,
            "對端網路": e.peer_network,
            "合約地址": e.address,
            "查證日期": e.verified_on,
            "官方文件來源": e.source_url,
        }
        for e in entries
    ]


def build_multichain_scan_rows(
    hits: Sequence[EvmChainProbeHit],
    *,
    active_chain_id: int | None = None,
) -> list[dict[str, str]]:
    """Format Etherscan V2 same-address multi-chain activity probe hits in UTC+8."""
    rows: list[dict[str, str]] = []
    for h in hits:
        is_current = active_chain_id is not None and h.chain_id == active_chain_id
        chain_title = f"{h.display_name}（目前檢視中）" if is_current else h.display_name
        if h.has_activity:
            status_zh = "發現公開交易紀錄"
        elif h.error_note:
            status_zh = f"探測受限（{h.error_note}）"
        else:
            status_zh = "無近期公開紀錄"
        latest_taipei = (
            h.latest_tx_utc.astimezone(_TAIPEI_TZ).strftime("%Y-%m-%d %H:%M:%S UTC+8")
            if h.latest_tx_utc is not None
            else "-"
        )
        rows.append(
            {
                "EVM 公鏈網路": chain_title,
                "Chain ID": str(h.chain_id),
                "活動快篩結果": status_zh,
                "近期主幣筆數（抽樣上限 5）": str(h.sample_native_count),
                "近期代幣筆數（抽樣上限 5）": str(h.sample_token_count),
                "偵測幣種": "、".join(h.sample_assets) if h.sample_assets else "-",
                "最近交易時間（UTC+8）": latest_taipei,
                "最近一筆 TxHash": h.latest_tx_hash or "-",
            }
        )
    return rows


def _describe_finding_zh(f: Finding) -> str:
    """Format one deterministic ``Finding`` into a concise, plain-Chinese diagnostic bullet."""
    p = f.params
    sig = str(p.get("signal_type") or "")
    tx_preview = f.tx_hashes[0] if f.tx_hashes else "-"
    if sig == "gas_fee_seeding":
        return (
            f"Gas 預注資後快速轉出：由 {p.get('gas_provider', '-')} 轉入 {p.get('gas_amount', '-')} "
            f"後約 {p.get('delay_seconds', '-')} 秒內轉出 {p.get('token_amount', '-')}（Tx: {tx_preview}）。"
        )
    if sig == "bridge_interaction":
        return (
            f"跨鏈橋交互（{p.get('protocol', '-')}／{p.get('peer_network', '-')}）："
            f"合計 {p.get('total_amount', '-')} {p.get('asset', '')}（Tx: {tx_preview}）。"
        )
    if sig == "high_turnover_sweep":
        return (
            f"跨日高比例單向清空（{p.get('span_days', '-')} 天內）：{p.get('asset', '')} "
            f"流入 {p.get('total_in', '-')}、流出 {p.get('total_out', '-')}（流出比 {p.get('out_to_in_ratio_pct', '-')}%，"
            f"僅流向 {p.get('unique_recipients', '-')} 個地址，Tx: {tx_preview}）。"
        )
    if f.pattern == "pass_through":
        mode_tag = (
            "24 小時內中繼過水"
            if p.get("relay_mode") == "extended_24h_relay"
            else "快進快出（30 分鐘內）"
        )
        return (
            f"{mode_tag}：{p.get('asset', '')} 流入 {p.get('total_in', '-')}、"
            f"流出 {p.get('total_out', '-')}（流出比 {p.get('out_to_in_ratio_pct', '-')}%，Tx: {tx_preview}）。"
        )
    if f.pattern == "baseline_spike" and p.get("spike_mode") == "dormant_activation":
        return (
            f"休眠錢包突然喚醒：沉寂 {p.get('dormant_days', '-')} 天後出現 {p.get('asset', '')} "
            f"單筆 {p.get('spike_amount', '-')} 資金異動（Tx: {tx_preview}）。"
        )
    if f.pattern in ("baseline_spike", "baseline_spike_taint"):
        return (
            f"歷史均量異常暴衝（{p.get('spike_ratio', '-')} 倍）：{p.get('asset', '')} "
            f"單筆達 {p.get('spike_amount', '-')}（Tx: {tx_preview}）。"
        )
    if f.pattern == "smurfing":
        return (
            f"短時多筆分散轉出（Smurfing）：{p.get('asset', '')} 共 {p.get('tx_count', '-')} 筆"
            f"流向 {p.get('unique_recipients', '-')} 個接收地址（Tx: {tx_preview}）。"
        )
    if f.pattern == "rapid_aggregation":
        return (
            f"短時多源快速歸集：{p.get('asset', '')} 自 {p.get('unique_senders', '-')} 個來源地址"
            f"匯入 {p.get('tx_count', '-')} 筆（Tx: {tx_preview}）。"
        )
    if f.pattern == "peel_chain":
        return f"疑似剝皮鏈（Peel Chain）：連續 {p.get('hop_count', '-')} 跳遞減轉移（Tx: {tx_preview}）。"
    if f.pattern == "fresh_wallet_throughput":
        return (
            f"新設錢包短時大額吞吐：啟用 {p.get('wallet_age_hours', '-')} 小時內處理 "
            f"{p.get('asset', '')} {p.get('volume', '-')}（Tx: {tx_preview}）。"
        )
    return f"檢出 {f.pattern} 態樣（佐證 {len(f.tx_hashes)} 筆，Tx: {tx_preview}）。"


def build_behavioral_diagnosis_summary(
    bundle: CaseBundle,
    findings: Sequence[Finding],
    forensics: ForensicsAnalysis,
) -> tuple[Literal["warning", "info"], str, list[str]]:
    """Build a top-of-page plain-Chinese behavioral diagnosis summary (no OFAC required)."""
    if findings:
        bullets = [_describe_finding_zh(f) for f in findings[:6]]
        if len(findings) > 6:
            bullets.append(
                f"另有 {len(findings) - 6} 項異常態樣，請見下方「異常態樣與動態雷達」明細。"
            )
        return (
            "warning",
            f"共檢出 {len(findings)} 項可疑鏈上行為態樣（純行為與結構比對，供人工複核）：",
            bullets,
        )

    target_norm = normalize_watchlist_key(bundle.target_address)
    in_count = 0
    out_count = 0
    counterparties: set[str] = set()
    for tx in bundle.transactions:
        if isinstance(tx, EvmTransfer):
            f_n = normalize_watchlist_key(tx.from_addr)
            t_n = normalize_watchlist_key(tx.to_addr) if tx.to_addr else ""
            if t_n == target_norm and f_n != target_norm:
                in_count += 1
                counterparties.add(f_n)
            elif f_n == target_norm and t_n != target_norm:
                out_count += 1
                counterparties.add(t_n)
        elif isinstance(tx, BtcTransaction):
            is_in = any(
                leg.address is not None and normalize_watchlist_key(leg.address) == target_norm
                for leg in tx.inputs
            )
            is_out = any(
                leg.address is not None and normalize_watchlist_key(leg.address) == target_norm
                for leg in tx.outputs
            )
            if is_out and not is_in:
                in_count += 1
            elif is_in:
                out_count += 1
            for leg in [*tx.inputs, *tx.outputs]:
                if leg.address is not None:
                    addr_n = normalize_watchlist_key(leg.address)
                    if addr_n != target_norm:
                        counterparties.add(addr_n)

    bullets = [
        f"目前納入視窗內共有轉入 {in_count} 筆、轉出 {out_count} 筆，往來對手地址 {len(counterparties)} 個。",
    ]
    if forensics.dust_poison_alerts:
        bullets.append(
            f"另檢出 {len(forensics.dust_poison_alerts)} 筆極小額粉塵／疑似投毒訊號，可於下方明細檢視。"
        )
    if not bundle.coverage.complete:
        bullets.append(
            f"目前資料涵蓋尚未完整（{bundle.coverage.returned} / {bundle.coverage.requested} 筆）；"
            "若為長期或高頻地址，建議展開「深入追蹤與過濾門檻」勾選「允許自動分頁抓取全部歷史交易」後重跑。"
        )
    else:
        bullets.append(
            "在完整視窗內未達快進快出（30 分鐘／24 小時 ≥ 85%）、跨日單向清空、拆分／歸集、剝皮鏈、休眠喚醒（≥ 14 天）或 Gas 代付門檻。"
        )
    return (
        "info",
        "純鏈上行為規則目前未觸發異常態樣（0 項），實際進出統計如下：",
        bullets,
    )
