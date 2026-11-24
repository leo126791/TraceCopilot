"""Deterministic-first + grounding-gated interactive Case Q&A orchestration.

Guarantees:
1. All numbers, asset totals, counterparty rankings, and peak time buckets are
   computed deterministically in Python with ``Decimal`` (never by LLM arithmetic).
2. Works 100% offline when ``LLM_PROVIDER=none`` or when LLM fails.
3. When an LLM is enabled, its output is gated by ``verify_evidence_claim`` before
   being exposed as ``verified_llm_answer_zh``.
"""

from __future__ import annotations

from collections import Counter, defaultdict
from dataclasses import dataclass
from datetime import datetime
from decimal import Decimal
from zoneinfo import ZoneInfo

from tracecopilot.config import AppConfig
from tracecopilot.detect import ForensicsAnalysis, normalize_watchlist_key
from tracecopilot.domain import BtcTransaction, CaseBundle, Chain, EvmTransfer, PipelineResult
from tracecopilot.grounding import verify_evidence_claim
from tracecopilot.llm import (
    LLMClient,
    LLMOutputInvalid,
    LLMUnavailable,
    answer_case_question_with_llm,
    create_llm_client,
    sanitize_question_text,
    sanitize_token_text,
)

_TAIPEI_TZ = ZoneInfo("Asia/Taipei")

PRESET_QA_QUESTIONS: tuple[str, ...] = (
    "統計各幣別轉入、轉出總額與淨流量",
    "列出前五大資金往來對手地址與金額佔比",
    "找出單筆最大金額交易與交易最密集時段",
    "摘要本案異常態樣、疑似投毒粉塵與離線制裁清單比對結果",
)


@dataclass(frozen=True)
class CaseQAResponse:
    """Result of answering an analyst question against a ``PipelineResult``."""

    question: str
    deterministic_summary_zh: str
    stats_rows: tuple[dict[str, str], ...]
    verified_llm_answer_zh: str | None
    verified_tx_hashes: tuple[str, ...]
    llm_status_zh: str
    needs_human_review: bool


def _fmt_taipei(dt: datetime | None) -> str:
    if dt is None:
        return "未確認"
    return dt.astimezone(_TAIPEI_TZ).strftime("%Y-%m-%d %H:%M:%S UTC+8")


def build_precomputed_case_stats(
    result: PipelineResult,
    forensics: ForensicsAnalysis,
) -> dict[str, object]:
    """Compute exact ``Decimal`` statistics for ``result.bundle``."""
    bundle = result.bundle
    if bundle is None:
        return {}

    target_norm = normalize_watchlist_key(bundle.target_address)
    asset_in: dict[str, Decimal] = defaultdict(lambda: Decimal(0))
    asset_out: dict[str, Decimal] = defaultdict(lambda: Decimal(0))
    asset_tx_count: Counter[str] = Counter()
    hour_buckets: Counter[str] = Counter()

    largest_tx: dict[str, str] | None = None
    largest_val = Decimal("-1")

    for tx in bundle.transactions:
        if tx.block_time is not None:
            hour_key = tx.block_time.astimezone(_TAIPEI_TZ).strftime("%Y-%m-%d %H:00 UTC+8")
            hour_buckets[hour_key] += 1

        if isinstance(tx, EvmTransfer):
            sym = sanitize_token_text(tx.asset_symbol)
            asset_tx_count[sym] += 1
            f_norm = normalize_watchlist_key(tx.from_addr)
            t_norm = normalize_watchlist_key(tx.to_addr) if tx.to_addr is not None else ""
            if t_norm == target_norm and f_norm != target_norm:
                asset_in[sym] += tx.amount
            elif f_norm == target_norm and t_norm != target_norm:
                asset_out[sym] += tx.amount
            if tx.amount > largest_val:
                largest_val = tx.amount
                largest_tx = {
                    "tx_hash": tx.tx_hash,
                    "asset_symbol": sym,
                    "amount": str(tx.amount),
                    "time_taipei": _fmt_taipei(tx.block_time),
                }
        elif isinstance(tx, BtcTransaction):
            sym = "BTC (sat)"
            asset_tx_count[sym] += 1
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
            total_out_sat = sum((Decimal(leg.value_sat) for leg in tx.outputs), Decimal(0))
            if out_sat > Decimal(0) and in_sat == Decimal(0):
                asset_in[sym] += out_sat
            elif in_sat > Decimal(0):
                asset_out[sym] += max(Decimal(0), in_sat - out_sat)
            if total_out_sat > largest_val:
                largest_val = total_out_sat
                largest_tx = {
                    "tx_hash": tx.tx_hash,
                    "asset_symbol": sym,
                    "amount": f"{total_out_sat} sat",
                    "time_taipei": _fmt_taipei(tx.block_time),
                }

    all_assets = sorted(set(asset_tx_count) | set(asset_in) | set(asset_out))
    asset_totals = [
        {
            "asset": sym,
            "tx_count": asset_tx_count[sym],
            "inbound_total": str(asset_in[sym]),
            "outbound_total": str(asset_out[sym]),
            "net_flow": str(asset_in[sym] - asset_out[sym]),
        }
        for sym in all_assets
    ]

    peak_hour, peak_count = hour_buckets.most_common(1)[0] if hour_buckets else ("無區塊時間", 0)

    top_in = [
        {
            "address": s.counterparty,
            "asset": s.asset_symbol,
            "amount": str(s.amount),
            "share_pct": f"{s.share_pct}%",
            "tx_count": s.tx_count,
        }
        for s in forensics.inbound_shares[:5]
    ]
    top_out = [
        {
            "address": s.counterparty,
            "asset": s.asset_symbol,
            "amount": str(s.amount),
            "share_pct": f"{s.share_pct}%",
            "tx_count": s.tx_count,
        }
        for s in forensics.outbound_shares[:5]
    ]

    return {
        "case_id": bundle.case_id,
        "chain": bundle.chain.value,
        "target_address": bundle.target_address,
        "tx_returned": bundle.coverage.returned,
        "coverage_complete": bundle.coverage.complete,
        "risk_score": result.risk_score or 0,
        "asset_totals": asset_totals,
        "largest_single_tx": largest_tx,
        "peak_hour_taipei": peak_hour,
        "peak_hour_tx_count": peak_count,
        "top_inbound_counterparties": top_in,
        "top_outbound_counterparties": top_out,
        "rule_findings": [f.pattern for f in result.findings],
        "dust_or_poison_alert_count": len(forensics.dust_poison_alerts),
        "watchlist_hit_count": len(forensics.watchlist_hits),
        "btc_cluster_count": len(forensics.btc_clusters),
    }


def _format_deterministic_response(
    question: str,
    bundle: CaseBundle,
    result: PipelineResult,
    forensics: ForensicsAnalysis,
    stats: dict[str, object],
) -> tuple[str, list[dict[str, str]]]:
    q_low = question.lower()
    asset_totals = stats.get("asset_totals")
    asset_list = asset_totals if isinstance(asset_totals, list) else []
    largest = stats.get("largest_single_tx")
    largest_map = largest if isinstance(largest, dict) else None
    peak_hour = str(stats.get("peak_hour_taipei", "無"))
    raw_peak = stats.get("peak_hour_tx_count", 0)
    peak_count = raw_peak if isinstance(raw_peak, int) else 0

    rows: list[dict[str, str]] = []
    bullets: list[str] = [
        f"案件涵蓋交易：{bundle.coverage.returned} 筆（完整度：{'完整' if bundle.coverage.complete else '部分截斷'}），"
        f"規則風險分數：{result.risk_score or 0} / 100。"
    ]

    if any(k in q_low for k in ("對手", "往來", "佔比", "上游", "下游", "counterpart", "top")):
        for s in forensics.inbound_shares[:5]:
            rows.append(
                {
                    "方向": "上游轉入",
                    "對手地址": s.counterparty,
                    "幣別": sanitize_token_text(s.asset_symbol)
                    if bundle.chain == Chain.ETHEREUM
                    else s.asset_symbol,
                    "金額": str(s.amount),
                    "比例佔比": f"{s.share_pct}%",
                    "筆數": str(s.tx_count),
                }
            )
        for s in forensics.outbound_shares[:5]:
            rows.append(
                {
                    "方向": "下游轉出",
                    "對手地址": s.counterparty,
                    "幣別": sanitize_token_text(s.asset_symbol)
                    if bundle.chain == Chain.ETHEREUM
                    else s.asset_symbol,
                    "金額": str(s.amount),
                    "比例佔比": f"{s.share_pct}%",
                    "筆數": str(s.tx_count),
                }
            )
        bullets.append(
            f"已依按金額比例法列出前五大上游轉入（共 {len(forensics.inbound_shares)} 組）"
            f"與下游轉出對手（共 {len(forensics.outbound_shares)} 組）。"
        )
    elif any(k in q_low for k in ("最大", "密集", "時段", "時間", "峰值", "max", "peak")):
        if largest_map is not None:
            bullets.append(
                f"單筆最大金額交易：{largest_map.get('tx_hash')}｜金額 {largest_map.get('amount')} "
                f"{largest_map.get('asset_symbol')}｜時間 {largest_map.get('time_taipei')}。"
            )
            rows.append(
                {
                    "統計項目": "單筆最大金額交易",
                    "數值／時間": f"{largest_map.get('amount')} {largest_map.get('asset_symbol')}（{largest_map.get('time_taipei')}）",
                    "佐證／說明": str(largest_map.get("tx_hash", "")),
                }
            )
        bullets.append(f"最密集交易小時區間：{peak_hour}（共 {peak_count} 筆）。")
        rows.append(
            {
                "統計項目": "最密集交易時段（UTC+8）",
                "數值／時間": f"{peak_hour}（{peak_count} 筆）",
                "佐證／說明": "以每小時區間統計",
            }
        )
    elif any(k in q_low for k in ("態樣", "投毒", "粉塵", "制裁", "ofac", "異常", "風險")):
        patterns = "、".join(f.pattern for f in result.findings) or "無觸發規則態樣"
        bullets.append(
            f"規則態樣：{patterns}；疑似零元／粉塵／投毒雜訊：{len(forensics.dust_poison_alerts)} 項；"
            f"離線制裁／觀察清單命中：{len(forensics.watchlist_hits)} 項。"
        )
        for f in result.findings:
            rows.append(
                {
                    "類別": "確定性規則態樣",
                    "項目": f.pattern,
                    "數量／權重": f"權重 {f.score_contribution}（{len(f.tx_hashes)} 筆）",
                    "說明": "暫定閾值（PROVISIONAL）" if f.provisional else "已確認",
                }
            )
        for hit in forensics.watchlist_hits:
            rows.append(
                {
                    "類別": "離線清單命中",
                    "項目": hit.entry.program,
                    "數量／權重": hit.role,
                    "說明": f"{hit.address} — {hit.entry.designation}",
                }
            )
        for al in forensics.dust_poison_alerts[:5]:
            rows.append(
                {
                    "類別": "投毒／粉塵雜訊提示",
                    "項目": al.alert_type,
                    "數量／權重": al.amount_display,
                    "說明": al.summary_zh,
                }
            )
    else:
        for item in asset_list:
            if not isinstance(item, dict):
                continue
            rows.append(
                {
                    "幣別": str(item.get("asset", "")),
                    "涉及筆數": str(item.get("tx_count", 0)),
                    "轉入總額": str(item.get("inbound_total", "0")),
                    "轉出總額": str(item.get("outbound_total", "0")),
                    "淨流量（轉入-轉出）": str(item.get("net_flow", "0")),
                }
            )
        if largest_map is not None:
            bullets.append(
                f"單筆最大移轉為 {largest_map.get('amount')} {largest_map.get('asset_symbol')} "
                f"（{largest_map.get('tx_hash')}），最密集時段為 {peak_hour}（{peak_count} 筆）。"
            )

    return " ".join(bullets), rows


def answer_case_question(
    question: str,
    result: PipelineResult,
    forensics: ForensicsAnalysis,
    cfg: AppConfig,
    *,
    llm_client: LLMClient | None = None,
) -> CaseQAResponse:
    """Answer an analyst question using deterministic stats + optional grounding-gated LLM."""
    clean_q = sanitize_question_text(question)
    if not clean_q:
        msg = "請輸入欲查詢之案件統計或證據問題。"
        raise ValueError(msg)
    if result.bundle is None:
        msg = "目前案件無正規化交易資料可供查詢。"
        raise ValueError(msg)

    bundle = result.bundle
    stats = build_precomputed_case_stats(result, forensics)
    det_summary, det_rows = _format_deterministic_response(
        clean_q, bundle, result, forensics, stats
    )

    client = llm_client
    if client is None and cfg.llm.provider != "none":
        client = create_llm_client(cfg.llm, data_dir=cfg.data_dir)

    if client is None:
        return CaseQAResponse(
            question=clean_q,
            deterministic_summary_zh=det_summary,
            stats_rows=tuple(det_rows),
            verified_llm_answer_zh=None,
            verified_tx_hashes=(),
            llm_status_zh="目前為純確定性統計模式（未啟用 LLM，所有數據由程式精確計算）。",
            needs_human_review=False,
        )

    try:
        llm_res = answer_case_question_with_llm(
            client,
            bundle,
            result.findings,
            question=clean_q,
            precomputed_stats=stats,
            max_input_items=cfg.llm.max_input_items,
            max_output_tokens=min(cfg.llm.max_output_tokens, 1200),
            timeout_s=cfg.llm.timeout_s,
        )
    except (LLMUnavailable, LLMOutputInvalid) as exc:
        return CaseQAResponse(
            question=clean_q,
            deterministic_summary_zh=det_summary,
            stats_rows=tuple(det_rows),
            verified_llm_answer_zh=None,
            verified_tx_hashes=(),
            llm_status_zh=f"LLM 輔助敘述暫不可用（{type(exc).__name__}），已自動降級顯示確定性統計結果。",
            needs_human_review=False,
        )

    verdict, checks, unreferenced = verify_evidence_claim(
        bundle,
        llm_res.parsed.answer_zh,
        llm_res.parsed.evidence,
    )
    if verdict == "verified":
        cited = tuple(dict.fromkeys(ev.tx_hash for ev in llm_res.parsed.evidence))
        return CaseQAResponse(
            question=clean_q,
            deterministic_summary_zh=det_summary,
            stats_rows=tuple(det_rows),
            verified_llm_answer_zh=llm_res.parsed.answer_zh,
            verified_tx_hashes=cited,
            llm_status_zh=(
                f"AI 輔助回答已通過確定性證據核對（模型：{llm_res.provider}/{llm_res.model}）。"
            ),
            needs_human_review=False,
        )

    reasons = sorted({r for c in checks for r in c.reasons})
    if unreferenced:
        reasons.append("unreferenced_tx_hash_in_text")
    reason_str = ", ".join(reasons) or verdict
    return CaseQAResponse(
        question=clean_q,
        deterministic_summary_zh=det_summary,
        stats_rows=tuple(det_rows),
        verified_llm_answer_zh=None,
        verified_tx_hashes=(),
        llm_status_zh=(
            f"[待人工複核] AI 輔助回答未通過確定性證據核對（原因：{reason_str}），"
            "依安全護欄不予顯示，請參考上方確定性統計數據。"
        ),
        needs_human_review=True,
    )
