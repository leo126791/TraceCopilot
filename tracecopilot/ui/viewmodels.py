"""Pure presentation view-models for the Streamlit UI (strictly no business logic)."""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass
from datetime import datetime
from zoneinfo import ZoneInfo

from tracecopilot.config import AppConfig
from tracecopilot.domain import (
    BtcTransaction,
    CaseBundle,
    EvmTransfer,
    Finding,
    PipelineResult,
)

_TAIPEI_TZ = ZoneInfo("Asia/Taipei")
_SAFE_SYMBOL_RE = re.compile(r"[A-Za-z0-9 ._\-]{1,32}")
_INVALID_ASSET_PLACEHOLDER = "<invalid-token-name>"


@dataclass(frozen=True)
class VerifiedFlagDisplay:
    """Grounded, verified LLM red-flag explanation safe to present as verified."""

    pattern: str
    explanation_zh: str
    tx_hashes: tuple[str, ...]


@dataclass(frozen=True)
class UnverifiedFlagDisplay:
    """Non-verified LLM red-flag placeholder requiring manual human review."""

    index: int
    pattern: str
    verdict: str
    reasons_text: str


@dataclass(frozen=True)
class LLMDisplaySections:
    """Strictly grounding-gated LLM display data for the UI."""

    status_text: str
    verified_summary: str | None
    verified_flags: tuple[VerifiedFlagDisplay, ...]
    unverified_flags: tuple[UnverifiedFlagDisplay, ...]
    review_items: tuple[str, ...]


@dataclass(frozen=True)
class CoverageSummaryView:
    """Formatted coverage range and notes for UI display."""

    requested: int
    returned: int
    complete: bool
    time_range_taipei: str
    notes: tuple[str, ...]


def _sanitize_symbol(raw: str) -> str:
    normalized = unicodedata.normalize("NFKC", raw.strip())
    return normalized if _SAFE_SYMBOL_RE.fullmatch(normalized) else _INVALID_ASSET_PLACEHOLDER


def format_time_taipei(dt: datetime | None) -> str:
    """Format an aware datetime in ``Asia/Taipei`` (UTC+8)."""
    if dt is None:
        return "未確認（無區塊時間）"
    return dt.astimezone(_TAIPEI_TZ).strftime("%Y-%m-%d %H:%M:%S UTC+8")


def build_findings_rows(findings: list[Finding]) -> list[dict[str, str | int]]:
    """Convert deterministic rule ``Finding`` objects into flat display table rows."""
    rows: list[dict[str, str | int]] = []
    for f in findings:
        params_str = "；".join(f"{k}={v}" for k, v in sorted(f.params.items()))
        rows.append(
            {
                "態樣": f.pattern,
                "規則版本": f.rule_version,
                "風險權重": f.score_contribution,
                "暫定閾值": "是（PROVISIONAL）" if f.provisional else "已確認",
                "觸發參數": params_str or "-",
                "佐證 TxHash 數": len(f.tx_hashes),
                "佐證 TxHash": ", ".join(f.tx_hashes),
            }
        )
    return rows


def build_transactions_rows(bundle: CaseBundle) -> list[dict[str, str]]:
    """Convert normalized EVM or BTC transactions into flat UTC+8 display rows."""
    rows: list[dict[str, str]] = []
    for tx in bundle.transactions:
        if isinstance(tx, EvmTransfer):
            safe_symbol = _sanitize_symbol(tx.asset_symbol)
            rows.append(
                {
                    "TxHash": tx.tx_hash,
                    "Log": str(tx.log_index) if tx.log_index is not None else "-",
                    "時間（UTC+8）": format_time_taipei(tx.block_time),
                    "來源（From / Inputs）": tx.from_addr,
                    "去向（To / Outputs）": tx.to_addr or "<contract-creation>",
                    "金額": f"{tx.amount} {safe_symbol}",
                    "資料來源": tx.provenance.source_api,
                }
            )
        elif isinstance(tx, BtcTransaction):
            in_str = "; ".join(
                f"{leg.address or '<non-standard-script>'} ({leg.value_sat} sat)"
                for leg in tx.inputs
            )
            out_str = "; ".join(
                f"{leg.address or '<non-standard-script>'} ({leg.value_sat} sat)"
                for leg in tx.outputs
            )
            total_out = sum(leg.value_sat for leg in tx.outputs)
            prefix = "" if tx.confirmed else "[未確認] "
            rows.append(
                {
                    "TxHash": tx.tx_hash,
                    "Log": "-",
                    "時間（UTC+8）": format_time_taipei(tx.block_time),
                    "來源（From / Inputs）": in_str or "-",
                    "去向（To / Outputs）": out_str or "-",
                    "金額": f"{prefix}合計輸出 {total_out} sat",
                    "資料來源": tx.provenance.source_api,
                }
            )
    return rows


def format_coverage_summary(bundle: CaseBundle) -> CoverageSummaryView:
    """Format ``bundle.coverage`` for prominent display in the UI."""
    cov = bundle.coverage
    oldest = format_time_taipei(cov.oldest) if cov.oldest is not None else "無"
    newest = format_time_taipei(cov.newest) if cov.newest is not None else "無"
    return CoverageSummaryView(
        requested=cov.requested,
        returned=cov.returned,
        complete=cov.complete,
        time_range_taipei=f"{oldest} ～ {newest}",
        notes=tuple(cov.notes),
    )


def build_llm_display_sections(result: PipelineResult) -> LLMDisplaySections:
    """Gate LLM explanation text strictly through ``result.grounding`` before UI rendering."""
    if result.explanation is None:
        return LLMDisplaySections(
            status_text="未使用 LLM 解釋（以下為確定性規則偵測結果）。",
            verified_summary=None,
            verified_flags=(),
            unverified_flags=(),
            review_items=(),
        )

    if result.grounding is None:
        notice = "LLM 解釋尚未通過證據核對，依安全規範不予顯示（待人工複核）。"
        return LLMDisplaySections(
            status_text=notice,
            verified_summary=None,
            verified_flags=(),
            unverified_flags=(),
            review_items=(notice,),
        )

    grounding = result.grounding
    explanation = result.explanation
    verified_summary = (
        explanation.case_summary_zh if grounding.summary_verdict == "verified" else None
    )

    verified_flags: list[VerifiedFlagDisplay] = []
    unverified_flags: list[UnverifiedFlagDisplay] = []
    for rf_res in grounding.red_flag_results:
        idx = rf_res.red_flag_index
        if rf_res.verdict == "verified" and 0 <= idx < len(explanation.red_flags):
            rf = explanation.red_flags[idx]
            verified_flags.append(
                VerifiedFlagDisplay(
                    pattern=rf.pattern,
                    explanation_zh=rf.explanation_zh,
                    tx_hashes=tuple(ev.tx_hash for ev in rf.evidence),
                )
            )
        else:
            reasons = sorted(
                {reason for chk in rf_res.evidence_checks for reason in chk.reasons},
            )
            if rf_res.unreferenced_hashes:
                reasons.append("unreferenced_tx_hash_in_text")
            unverified_flags.append(
                UnverifiedFlagDisplay(
                    index=idx + 1,
                    pattern=rf_res.pattern,
                    verdict=rf_res.verdict,
                    reasons_text=", ".join(reasons) or rf_res.verdict,
                )
            )

    status_text = (
        "LLM 解釋已通過確定性證據核對。"
        if grounding.all_verified
        else "部分或全部 LLM 項目未通過證據核對，已標示「待人工複核」。"
    )
    return LLMDisplaySections(
        status_text=status_text,
        verified_summary=verified_summary,
        verified_flags=tuple(verified_flags),
        unverified_flags=tuple(unverified_flags),
        review_items=tuple(grounding.review_items),
    )


def build_ui_env(
    *,
    base_cfg: AppConfig,
    etherscan_api_key: str,
    llm_provider: str,
    llm_api_key: str,
) -> dict[str, str]:
    """Build an explicit env mapping using ONLY user-entered UI keys (no ``.env`` fallback)."""
    return {
        "ETHERSCAN_API_KEY": etherscan_api_key.strip(),
        "ETHERSCAN_BASE_URL": base_cfg.data_sources.etherscan_base_url,
        "ETHERSCAN_RPS": str(base_cfg.data_sources.etherscan_rps),
        "BLOCKSTREAM_BASE_URL": base_cfg.data_sources.blockstream_base_url,
        "BLOCKSTREAM_RPS": str(base_cfg.data_sources.blockstream_rps),
        "HTTP_TIMEOUT_S": str(base_cfg.data_sources.http_timeout_s),
        "HTTP_MAX_RETRIES": str(base_cfg.data_sources.http_max_retries),
        "LLM_PROVIDER": llm_provider,
        "LLM_API_KEY": llm_api_key.strip(),
        "LOG_LEVEL": base_cfg.log_level,
        "LLM_DEBUG_DUMP": "1" if base_cfg.llm.debug_dump else "0",
        "TRACECOPILOT_DATA_DIR": str(base_cfg.data_dir),
    }
