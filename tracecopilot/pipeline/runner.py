"""End-to-end investigation pipeline orchestrator with graceful degradation."""

from __future__ import annotations

import re
from collections.abc import Callable, Sequence
from decimal import Decimal
from enum import Enum
from pathlib import Path
from typing import Any, Literal

from tracecopilot.config import AppConfig, ConfigError
from tracecopilot.detect import build_default_detectors, load_ofac_watchlist, run_detectors
from tracecopilot.domain import (
    BtcTransaction,
    CaseBundle,
    Chain,
    EvmTransfer,
    Finding,
    GroundingReport,
    LLMExplanation,
    PipelineResult,
    PipelineStatus,
    TransactionRecord,
)
from tracecopilot.graph import export_graph_html
from tracecopilot.grounding import verify_explanation
from tracecopilot.ingest import IngestError, ingest_address
from tracecopilot.llm import (
    LLMClient,
    LLMOutputInvalid,
    LLMUnavailable,
    create_llm_client,
    explain_case,
)
from tracecopilot.pipeline.storage import save_case_result
from tracecopilot.pipeline.watchlist import load_custom_watchlist
from tracecopilot.report import DEFAULT_TYPOLOGY_PATH, export_report_pdf


class _Sentinel(Enum):
    UNSET = "UNSET"


_UNSET: Literal[_Sentinel.UNSET] = _Sentinel.UNSET
_CTRL_RE = re.compile(r"[\x00-\x1f\x7f]+")

GraphExporter = Callable[[CaseBundle, list[Finding], Path], tuple[Path, Any]]
PdfExporter = Callable[..., Path]


def _is_nonzero_tx(tx: TransactionRecord) -> bool:
    if isinstance(tx, EvmTransfer):
        return tx.amount > Decimal(0)
    if isinstance(tx, BtcTransaction):
        return sum(leg.value_sat for leg in tx.outputs) > 0
    return True


def run_investigation(
    chain: Chain,
    address: str,
    cfg: AppConfig,
    *,
    limit: int = 50,
    fetch_all: bool = False,
    filter_zero_value: bool = True,
    case_id: str | None = None,
    llm_client: LLMClient | None | Literal[_Sentinel.UNSET] = _UNSET,
    graph_exporter: GraphExporter | None = None,
    pdf_exporter: PdfExporter | None = None,
    typology_path: Path = DEFAULT_TYPOLOGY_PATH,
    persist_case: bool = True,
    retry_wait_s: float = 0.5,
    lookup_first_seen: bool = False,
    upstream_hops: int = 1,
    sort_order: Literal["desc", "asc"] = "desc",
    intake_notes: Sequence[str] = (),
    on_stage: Callable[[str], None] | None = None,
) -> PipelineResult:
    """Execute ingest -> detect -> llm -> grounding -> graph -> report with degradation."""
    warnings: list[str] = []
    degraded = False

    def _notify(stage_text: str) -> None:
        if on_stage is not None:
            on_stage(stage_text)

    # Stage 1: Ingest (with optional first-seen check & bounded upstream taint hops)
    _notify(
        "1/4 自動分頁擷取完整鏈上公開交易與上游溯源中..."
        if fetch_all
        else "1/4 擷取鏈上公開交易資料與上游溯源中..."
    )
    try:
        bundle = ingest_address(
            chain,
            address,
            cfg.data_sources,
            data_dir=cfg.data_dir,
            limit=limit,
            fetch_all=fetch_all,
            filter_zero_value=filter_zero_value,
            case_id=case_id,
            retry_wait_s=retry_wait_s,
            lookup_first_seen=lookup_first_seen,
            upstream_hops=upstream_hops,
            sort_order=sort_order,
        )
    except (ConfigError, IngestError) as exc:
        warnings.append(f"資料擷取失敗：{exc}")
        return PipelineResult(status="failed", warnings=warnings)

    if filter_zero_value:
        nonzero_txs = [tx for tx in bundle.transactions if _is_nonzero_tx(tx)]
        if len(nonzero_txs) != len(bundle.transactions):
            dropped = len(bundle.transactions) - len(nonzero_txs)
            extra_notes = list(bundle.coverage.notes)
            if not any("zero-value" in n for n in extra_notes):
                extra_notes.append(f"filtered {dropped} zero-value transfer(s)")
            bundle = bundle.model_copy(
                update={
                    "transactions": nonzero_txs,
                    "coverage": bundle.coverage.model_copy(
                        update={
                            "returned": len(nonzero_txs),
                            "notes": extra_notes,
                        }
                    ),
                }
            )

    if not bundle.coverage.complete:
        degraded = True
        warnings.append("資料涵蓋範圍不完整（complete=False），請專責人員留意未涵蓋之交易區段。")

    clean_intake = [
        _CTRL_RE.sub(" ", note).strip()[:200] for note in intake_notes if note and note.strip()
    ]
    clean_intake = [n for n in clean_intake if n]
    if clean_intake:
        bundle = bundle.model_copy(
            update={
                "coverage": bundle.coverage.model_copy(
                    update={"notes": [*clean_intake, *bundle.coverage.notes]}
                )
            }
        )

    # Stage 2: Deterministic Rule & Dynamic Behavioral Detection
    _notify("2/4 執行確定性異常態樣與動態行為污點偵測中...")
    combined_watchlist = [*load_ofac_watchlist(), *load_custom_watchlist(cfg.data_dir)]
    active_detectors = build_default_detectors(watchlist_entries=combined_watchlist)
    findings, risk_score = run_detectors(bundle, cfg.rules, detectors=active_detectors)

    # Stage 3 & 4: Optional LLM Explanation + Mandatory Deterministic Grounding
    explanation: LLMExplanation | None = None
    grounding: GroundingReport | None = None

    resolved_llm: LLMClient | None
    if llm_client is _UNSET:
        try:
            resolved_llm = create_llm_client(cfg.llm, data_dir=cfg.data_dir)
        except ConfigError as exc:
            degraded = True
            resolved_llm = None
            warnings.append(f"LLM 解釋不可用，以下為規則偵測結果（設定錯誤：{exc}）。")
    else:
        resolved_llm = llm_client

    if resolved_llm is None:
        if cfg.llm.provider == "none" and llm_client is _UNSET:
            warnings.append("未使用 LLM 解釋（LLM_PROVIDER=none），以下為規則偵測結果。")
    else:
        model_label = cfg.llm.model or cfg.llm.provider
        _notify(f"3/4 呼叫 LLM（{model_label}）並執行確定性證據核對中...")
        try:
            llm_res, truncated = explain_case(
                resolved_llm,
                bundle,
                findings,
                max_input_items=cfg.llm.max_input_items,
                max_output_tokens=cfg.llm.max_output_tokens,
                timeout_s=cfg.llm.timeout_s,
            )
            explanation = llm_res.parsed
            if truncated:
                degraded = True
                warnings.append(
                    f"送入 LLM 之交易筆數超過上限（{cfg.llm.max_input_items} 筆）已截斷。"
                )
            grounding = verify_explanation(bundle, explanation)
            if not grounding.all_verified:
                degraded = True
                warnings.append(
                    "部分或全部 LLM 紅旗未通過確定性證據核對，已標示「待人工複核」並列入待確認事項。"
                )
        except (LLMUnavailable, LLMOutputInvalid) as exc:
            degraded = True
            explanation = None
            grounding = None
            warnings.append(f"LLM 解釋不可用，以下為規則偵測結果（{type(exc).__name__}）。")

    # Stage 5: Graph Export
    _notify("4/4 產出資金流向圖譜與 STR 初審草稿 PDF 中...")
    graph_html_path: str | None = None
    graph_out = cfg.data_dir / "graphs" / f"{bundle.case_id}.html"
    run_graph: GraphExporter = graph_exporter if graph_exporter is not None else export_graph_html
    try:
        written_graph, _meta = run_graph(bundle, findings, graph_out)
        graph_html_path = str(written_graph)
    except Exception as exc:
        degraded = True
        warnings.append(f"資金流向圖譜產生失敗，其餘結果照常顯示（{type(exc).__name__}）。")

    # Stage 6: Draft STR PDF Report Export
    report_pdf_path: str | None = None
    pdf_out = cfg.data_dir / "reports" / f"{bundle.case_id}.pdf"
    run_pdf: PdfExporter = pdf_exporter if pdf_exporter is not None else export_report_pdf
    try:
        written_pdf = run_pdf(
            bundle=bundle,
            findings=findings,
            risk_score=risk_score,
            output_path=pdf_out,
            explanation=explanation,
            grounding=grounding,
            typology_path=typology_path,
        )
        report_pdf_path = str(written_pdf)
    except Exception as exc:
        degraded = True
        warnings.append(f"STR 初審草稿 PDF 產生失敗，其餘結果照常顯示（{type(exc).__name__}）。")

    status: PipelineStatus = "degraded" if degraded else "ok"
    result = PipelineResult(
        status=status,
        warnings=warnings,
        bundle=bundle,
        findings=findings,
        risk_score=risk_score,
        explanation=explanation,
        grounding=grounding,
        graph_html_path=graph_html_path,
        report_pdf_path=report_pdf_path,
    )

    if persist_case:
        save_case_result(result, cfg.data_dir)

    return result
