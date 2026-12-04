"""STR draft HTML & PDF report renderer using Jinja2 (autoescape) and WeasyPrint."""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from zoneinfo import ZoneInfo

from jinja2 import Environment, FileSystemLoader, select_autoescape

from tracecopilot.domain import (
    BtcLeg,
    BtcTransaction,
    CaseBundle,
    Chain,
    EvmTransfer,
    Finding,
    GroundingReport,
    LLMExplanation,
)
from tracecopilot.report.typology import (
    DEFAULT_TYPOLOGY_PATH,
    TypologyEntry,
    load_typology_reference,
)

FIXED_FOOTER_DISCLAIMER = "內部輔助文書，非正式申報，須經專責人員複核"

_TAIPEI_TZ = ZoneInfo("Asia/Taipei")
_TEMPLATES_DIR = Path(__file__).resolve().parent / "templates"
_FONTS_DIR = Path(__file__).resolve().parent / "fonts"
_SAFE_SYMBOL_RE = re.compile(r"[A-Za-z0-9 ._\-]{1,32}")
_INVALID_ASSET_PLACEHOLDER = "<invalid-token-name>"


@dataclass(frozen=True)
class _FindingRow:
    pattern: str
    display_name_zh: str
    reference_code: str
    score_contribution: int
    rule_version: str
    provisional: bool
    params_summary: str
    tx_hashes: tuple[str, ...]


@dataclass(frozen=True)
class _VerifiedRedFlagView:
    pattern: str
    display_name_zh: str
    explanation_zh: str
    tx_hashes: tuple[str, ...]


@dataclass(frozen=True)
class _UnverifiedRedFlagView:
    index: int
    pattern: str
    verdict: str
    reasons_text: str


@dataclass(frozen=True)
class _TxRow:
    tx_hash: str
    log_index: int | None
    time_taipei: str
    from_summary: str
    to_summary: str
    amount_summary: str


@dataclass(frozen=True)
class _ProvenanceRow:
    source_api: str
    fetched_at_taipei: str
    raw_ref: str


def _sanitize_symbol(raw: str) -> str:
    normalized = unicodedata.normalize("NFKC", raw.strip())
    return normalized if _SAFE_SYMBOL_RE.fullmatch(normalized) else _INVALID_ASSET_PLACEHOLDER


def _fmt_taipei(dt: datetime | None) -> str:
    if dt is None:
        return "未確認（無區塊時間）"
    return dt.astimezone(_TAIPEI_TZ).strftime("%Y-%m-%d %H:%M:%S UTC+8")


def _find_bundled_font_uri() -> str | None:
    if not _FONTS_DIR.is_dir():
        return None
    for ext in ("*.otf", "*.ttf", "*.woff2"):
        for font_file in sorted(_FONTS_DIR.glob(ext)):
            return font_file.resolve().as_uri()
    return None


_MAX_PDF_BTC_LEGS_PER_SIDE = 8


def _summarize_btc_legs(legs: list[BtcLeg], *, target_lower: str) -> str:
    if len(legs) <= _MAX_PDF_BTC_LEGS_PER_SIDE:
        return "; ".join(
            f"{leg.address or '<non-standard-script>'} ({leg.value_sat} sat)" for leg in legs
        )
    priority = [leg for leg in legs if (leg.address or "").lower() == target_lower]
    others = sorted(
        [leg for leg in legs if (leg.address or "").lower() != target_lower],
        key=lambda item: (-item.value_sat, item.index),
    )
    selected = [*priority, *others[: max(0, _MAX_PDF_BTC_LEGS_PER_SIDE - len(priority))]]
    selected.sort(key=lambda item: item.index)
    omitted = max(0, len(legs) - len(selected))
    head = "; ".join(
        f"{leg.address or '<non-standard-script>'} ({leg.value_sat} sat)" for leg in selected
    )
    return (
        f"{head}; ...（另有 {omitted} 筆 UTXO，共 {len(legs)} 筆，完整明細見數位證物包 CSV/JSON）"
    )


def _build_tx_row(tx: EvmTransfer | BtcTransaction, *, target_lower: str = "") -> _TxRow:
    if isinstance(tx, EvmTransfer):
        safe_symbol = _sanitize_symbol(tx.asset_symbol)
        return _TxRow(
            tx_hash=tx.tx_hash,
            log_index=tx.log_index,
            time_taipei=_fmt_taipei(tx.block_time),
            from_summary=tx.from_addr,
            to_summary=tx.to_addr or "<contract-creation>",
            amount_summary=f"{tx.amount} {safe_symbol}",
        )
    in_summary = _summarize_btc_legs(tx.inputs, target_lower=target_lower)
    out_summary = _summarize_btc_legs(tx.outputs, target_lower=target_lower)
    total_out_sat = sum(leg.value_sat for leg in tx.outputs)
    status_prefix = "" if tx.confirmed else "[未確認] "
    return _TxRow(
        tx_hash=tx.tx_hash,
        log_index=None,
        time_taipei=_fmt_taipei(tx.block_time),
        from_summary=in_summary or "-",
        to_summary=out_summary or "-",
        amount_summary=f"{status_prefix}合計輸出 {total_out_sat} sat",
    )


def _build_provenance_rows(bundle: CaseBundle) -> list[_ProvenanceRow]:
    seen: set[tuple[str, str, str]] = set()
    rows: list[_ProvenanceRow] = []
    for tx in bundle.transactions:
        p = tx.provenance
        t_str = _fmt_taipei(p.fetched_at)
        key = (p.source_api, t_str, p.raw_ref)
        if key not in seen:
            seen.add(key)
            rows.append(_ProvenanceRow(p.source_api, t_str, p.raw_ref))
    return rows


def _prepare_llm_views(
    explanation: LLMExplanation | None,
    grounding: GroundingReport | None,
    typology: dict[str, TypologyEntry],
) -> tuple[
    str,
    str | None,
    list[_VerifiedRedFlagView],
    list[_UnverifiedRedFlagView],
    list[str],
]:
    review_additions: list[str] = []
    if explanation is None:
        return "未使用 LLM 解釋（以下為規則偵測結果）", None, [], [], review_additions

    # SKILL.md §4-C-12: Ungrounded LLM output must NEVER be written into the report.
    if grounding is None:
        notice = "LLM 解釋尚未通過證據核對，依安全規範未寫入報告（待人工複核）。"
        review_additions.append(notice)
        return notice, None, [], [], review_additions

    verified_summary: str | None = (
        explanation.case_summary_zh if grounding.summary_verdict == "verified" else None
    )
    verified_flags: list[_VerifiedRedFlagView] = []
    unverified_flags: list[_UnverifiedRedFlagView] = []

    for rf_res in grounding.red_flag_results:
        idx = rf_res.red_flag_index
        if rf_res.verdict == "verified" and 0 <= idx < len(explanation.red_flags):
            rf = explanation.red_flags[idx]
            entry = typology.get(rf.pattern)
            verified_flags.append(
                _VerifiedRedFlagView(
                    pattern=rf.pattern,
                    display_name_zh=entry.display_name_zh if entry else rf.pattern,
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
                _UnverifiedRedFlagView(
                    index=idx + 1,
                    pattern=rf_res.pattern,
                    verdict=rf_res.verdict,
                    reasons_text=", ".join(reasons) or rf_res.verdict,
                )
            )

    review_additions.extend(grounding.review_items)
    status_zh = (
        "已通過確定性證據核對"
        if grounding.all_verified
        else "部分或全部項目未通過證據核對（詳見待確認事項）"
    )
    return status_zh, verified_summary, verified_flags, unverified_flags, review_additions


def _extract_intake_fields(notes: list[str]) -> tuple[str, str, str]:
    """Extract analyst intake fields (case note, anchor TxHash, tracked asset) from notes."""
    ctrl = re.compile(r"[\x00-\x1f\x7f]+")
    case_note = anchor = asset = ""
    for note in notes:
        if note.startswith("case_note=") and not case_note:
            case_note = ctrl.sub(" ", note[len("case_note=") :]).strip()
        elif note.startswith("anchor_tx_hash=") and not anchor:
            anchor = ctrl.sub(" ", note[len("anchor_tx_hash=") :]).strip()
        elif note.startswith("tracked_asset=") and not asset:
            asset = ctrl.sub(" ", note[len("tracked_asset=") :]).strip()
    return case_note, anchor, asset


def render_report_html(
    *,
    bundle: CaseBundle,
    findings: list[Finding],
    risk_score: int,
    explanation: LLMExplanation | None = None,
    grounding: GroundingReport | None = None,
    typology_path: Path = DEFAULT_TYPOLOGY_PATH,
    generated_at: datetime | None = None,
) -> str:
    """Render the draft STR report as autoescaped HTML."""
    typology = load_typology_reference(typology_path)
    llm_status_zh, verified_summary_zh, verified_flags, unverified_flags, llm_reviews = (
        _prepare_llm_views(explanation, grounding, typology)
    )

    finding_rows: list[_FindingRow] = []
    for f in findings:
        entry = typology.get(f.pattern)
        params_summary = "；".join(f"{k}={v}" for k, v in sorted(f.params.items()))
        finding_rows.append(
            _FindingRow(
                pattern=f.pattern,
                display_name_zh=entry.display_name_zh if entry else f.pattern,
                reference_code=entry.reference_code if entry else "PROVISIONAL",
                score_contribution=f.score_contribution,
                rule_version=f.rule_version,
                provisional=f.provisional,
                params_summary=params_summary or "-",
                tx_hashes=tuple(f.tx_hashes),
            )
        )

    review_items: list[str] = list(llm_reviews)
    if not bundle.coverage.complete:
        review_items.append("資料涵蓋範圍未完整（complete=False），專責人員須確認截斷區段。")
    if any(f.provisional for f in findings):
        review_items.append("部分命中規則採用 PROVISIONAL 暫定閾值，請結合機構內規複核。")

    env = Environment(
        loader=FileSystemLoader(str(_TEMPLATES_DIR)),
        autoescape=select_autoescape(enabled_extensions=("html", "xml"), default=True),
    )
    template = env.get_template("str_draft.html")

    now_utc = generated_at if generated_at is not None else datetime.now(UTC)
    if bundle.chain == Chain.BITCOIN:
        chain_label = "Bitcoin（比特幣主網）"
    elif (bundle.evm_chain_id or 1) == 1:
        chain_label = "Ethereum（以太坊主網）"
    else:
        clean_net = re.sub(r"[\x00-\x1f\x7f]+", " ", bundle.evm_network or "").strip()
        net_disp = clean_net or f"EVM Chain {bundle.evm_chain_id}"
        chain_label = f"EVM 多鏈 — {net_disp} (chainid={bundle.evm_chain_id})"
    intake_case_note, intake_anchor_hash, intake_tracked_asset = _extract_intake_fields(
        list(bundle.coverage.notes)
    )
    return template.render(
        case_id=bundle.case_id,
        case_note=intake_case_note,
        anchor_tx_hash=intake_anchor_hash,
        tracked_asset=intake_tracked_asset,
        chain_label=chain_label,
        target_address=bundle.target_address,
        risk_score=risk_score,
        generated_at_taipei=_fmt_taipei(now_utc),
        llm_status_zh=llm_status_zh,
        verified_summary_zh=verified_summary_zh,
        findings=findings,
        finding_rows=finding_rows,
        verified_red_flags=verified_flags,
        unverified_red_flags=unverified_flags,
        tx_rows=[
            _build_tx_row(tx, target_lower=bundle.target_address.lower())
            for tx in bundle.transactions
        ],
        provenance_rows=_build_provenance_rows(bundle),
        show_etherscan_attribution=bundle.chain == Chain.ETHEREUM,
        coverage_requested=bundle.coverage.requested,
        coverage_returned=bundle.coverage.returned,
        coverage_complete=bundle.coverage.complete,
        coverage_oldest_taipei=(
            _fmt_taipei(bundle.coverage.oldest) if bundle.coverage.oldest is not None else "無"
        ),
        coverage_newest_taipei=(
            _fmt_taipei(bundle.coverage.newest) if bundle.coverage.newest is not None else "無"
        ),
        coverage_notes=list(bundle.coverage.notes),
        review_items=review_items,
        footer_disclaimer=FIXED_FOOTER_DISCLAIMER,
        bundled_font_uri=_find_bundled_font_uri(),
    )


def export_report_pdf(
    *,
    bundle: CaseBundle,
    findings: list[Finding],
    risk_score: int,
    output_path: Path,
    explanation: LLMExplanation | None = None,
    grounding: GroundingReport | None = None,
    typology_path: Path = DEFAULT_TYPOLOGY_PATH,
    generated_at: datetime | None = None,
) -> Path:
    """Render the draft STR report to PDF via WeasyPrint and write to ``output_path``."""
    import weasyprint

    html_text = render_report_html(
        bundle=bundle,
        findings=findings,
        risk_score=risk_score,
        explanation=explanation,
        grounding=grounding,
        typology_path=typology_path,
        generated_at=generated_at,
    )
    output_path.parent.mkdir(parents=True, exist_ok=True)
    weasyprint.HTML(string=html_text).write_pdf(target=str(output_path))
    return output_path
