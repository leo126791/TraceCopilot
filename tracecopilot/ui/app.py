"""Streamlit presentation layer for TraceCopilot.

Presentation-only entrypoint (``make run``):
- Contains zero business logic and never makes direct HTTP or LLM SDK calls.
- Never injects raw HTML via markdown; embeds PyVis via ``streamlit.components.v1.html``.
- Renders solely from ``PipelineResult`` with strict grounding gating.
"""

from __future__ import annotations

import inspect
import time
from contextlib import nullcontext
from dataclasses import dataclass
from decimal import ROUND_HALF_UP, Decimal
from pathlib import Path
from typing import Any, Literal
from zoneinfo import ZoneInfo

import pandas as pd
import streamlit as st
import streamlit.components.v1 as components

from tracecopilot.config import (
    AppConfig,
    ConfigError,
    EvmChainSpec,
    load_config,
    load_evm_chains_catalog,
    load_models_catalog,
    resolve_evm_chain_spec,
)
from tracecopilot.domain import BtcTransaction, CaseBundle, Chain, PipelineResult
from tracecopilot.ingest import IngestError, InvalidAddressError, validate_btc_address
from tracecopilot.pipeline import (
    BENCHMARK_CASES,
    PRESET_QA_QUESTIONS,
    TAG_CATEGORIES,
    AddressTag,
    BehavioralRadarSummary,
    BenchmarkLoadResult,
    CaseQAResponse,
    EvmChainProbeHit,
    ForensicsAnalysis,
    RetrievalSummary,
    add_custom_watchlist_addresses,
    analyze_behavioral_radar,
    analyze_case_forensics,
    answer_case_question,
    build_evidence_package,
    delete_address_tag,
    delete_custom_watchlist_address,
    list_saved_cases,
    load_address_tags,
    load_benchmark_case,
    load_case_result,
    load_custom_watchlist,
    load_evm_bridges,
    load_ofac_watchlist,
    merge_demo_and_user_tags,
    retrieve_case_references,
    run_investigation,
    scan_evm_multichain_activity,
    upsert_address_tag,
)
from tracecopilot.report import FIXED_FOOTER_DISCLAIMER
from tracecopilot.ui.forensic_views import (
    TRACKED_ASSET_OPTIONS,
    DirectionFilter,
    TimelineGranularity,
    build_behavioral_baseline_rows,
    build_behavioral_diagnosis_summary,
    build_bridge_alert_rows,
    build_bridge_catalog_rows,
    build_btc_cluster_rows,
    build_coinjoin_rows,
    build_custom_watchlist_rows,
    build_digest_rows,
    build_dust_poison_rows,
    build_flow_motivation_rows,
    build_flow_share_rows,
    build_gas_seeding_rows,
    build_intake_notes,
    build_multichain_scan_rows,
    build_timeline_view,
    build_watchlist_hit_rows,
    evaluate_anchor_tx,
    filter_case_transactions,
    format_wallet_age_summary,
    list_case_assets,
    parse_intake_notes,
    parse_min_amount_input,
    validate_optional_tx_hash,
)
from tracecopilot.ui.viewmodels import (
    NodeDetailView,
    build_address_summary_rows,
    build_findings_rows,
    build_graph_legend_items,
    build_llm_display_sections,
    build_node_details_map,
    build_retrieval_rows,
    build_tags_summary_rows,
    build_transactions_rows,
    build_ui_env,
    collect_historical_bridge_txs,
    format_chain_display,
    format_coverage_summary,
    format_nav_breadcrumb,
    inject_graph_node_inspector,
)

_CHAIN_OPTIONS: dict[str, Chain] = {
    "Ethereum": Chain.ETHEREUM,
    "Bitcoin": Chain.BITCOIN,
}
_CHAIN_LABELS: dict[Chain, str] = {v: k for k, v in _CHAIN_OPTIONS.items()}
_LLM_PROVIDER_OPTIONS: tuple[str, ...] = ("none", "iai", "gemini", "openai")
_SORT_ORDER_OPTIONS: dict[str, Literal["desc", "asc"]] = {
    "最新交易視窗（由新到舊，預設查近期動態）": "desc",
    "首筆／案發初期視窗（由舊到新，查歷史事件／避開事後空投）": "asc",
}
_NATIVE_ASSET_CHAIN_IDS: dict[str, int] = {"POL": 137, "BNB": 56}
_TAIPEI_DISPLAY_TZ = ZoneInfo("Asia/Taipei")


@dataclass(frozen=True)
class GlobalFilterSettings:
    """Advanced intake-panel filter thresholds applied to the transactions tab."""

    min_amount_raw: str = "0"
    hide_noise: bool = False
    after_anchor: bool = False


def _resolve_effective_chain(
    selected_chain: Chain,
    address: str,
    tracked_asset: str,
    evm_chain_id: int,
) -> tuple[Chain, int]:
    """Infer chain / EVM network from tracked asset and address format (display-only logic)."""
    addr = address.strip()
    is_evm_addr = addr[:2].lower() == "0x"
    if tracked_asset == "BTC (sat)":
        return Chain.BITCOIN, evm_chain_id
    if tracked_asset not in ("ALL", "") and is_evm_addr:
        resolved_id = evm_chain_id
        if evm_chain_id == 1 and tracked_asset in _NATIVE_ASSET_CHAIN_IDS:
            resolved_id = _NATIVE_ASSET_CHAIN_IDS[tracked_asset]
        return Chain.ETHEREUM, resolved_id
    if selected_chain == Chain.ETHEREUM and addr and not is_evm_addr:
        try:
            validate_btc_address(addr)
        except InvalidAddressError:
            return selected_chain, evm_chain_id
        return Chain.BITCOIN, evm_chain_id
    return selected_chain, evm_chain_id


def _card() -> Any:
    """Bordered container when supported by the active Streamlit runtime."""
    return st.container(border=True) if hasattr(st, "container") else nullcontext()


def load_base_config(env_file: Path | None = Path(".env")) -> AppConfig:
    """Load local configuration, including gitignored ``.env`` defaults when present."""
    return load_config(env_file=env_file)


def _list_verified_models(provider: str) -> list[str]:
    """Read verified model choices for ``provider`` from ``config/models.toml`` (never hardcoded)."""
    if provider == "none":
        return []
    try:
        catalog = load_models_catalog()
    except ConfigError:
        return []
    entry = catalog.providers.get(provider)
    if entry is None:
        return []
    candidates = [entry.model.strip(), *(m.strip() for m in entry.allowed_models)]
    return list(dict.fromkeys(m for m in candidates if m and m.upper() != "TODO"))


def _load_evm_chain_options() -> tuple[list[str], dict[str, EvmChainSpec], dict[int, str]]:
    """Load configured Etherscan V2 EVM networks from ``config/evm_chains.toml``."""
    try:
        specs = list(load_evm_chains_catalog().chains)
    except ConfigError:
        specs = []
    if not specs:
        specs = [resolve_evm_chain_spec(1)]
    labels: list[str] = []
    by_label: dict[str, EvmChainSpec] = {}
    label_by_id: dict[int, str] = {}
    for spec in specs:
        lbl = f"{spec.display_name} [chainid={spec.chain_id}]"
        labels.append(lbl)
        by_label[lbl] = spec
        label_by_id[spec.chain_id] = lbl
    return labels, by_label, label_by_id


def _open_address_detail_dialog(
    detail: NodeDetailView,
    chain: Chain,
    *,
    data_dir: Path | None = None,
    evm_chain_id: int | None = None,
) -> None:
    @st.dialog("地址詳細資料", width="large")
    def _dialog() -> None:
        st.caption(f"角色：{detail.role}")
        st.code(detail.node_id, language=None)
        if detail.user_tag:
            st.info(
                f"人工自訂標籤（本機）：[{detail.user_tag_category}] {detail.user_tag}"
                + (f"｜備註：{detail.user_tag_note}" if detail.user_tag_note else "")
            )

        c1, c2, c3 = st.columns(3)
        c1.metric("涉及交易筆數", detail.tx_count)
        c2.metric("轉入筆數", detail.inbound_count)
        c3.metric("轉出筆數", detail.outbound_count)

        st.write(f"**轉入合計**：{'、'.join(detail.inbound_totals) or '無'}")
        st.write(f"**轉出合計**：{'、'.join(detail.outbound_totals) or '無'}")
        st.write(f"**涉入疑似態樣**：{'、'.join(detail.patterns) or '無'}")
        st.caption(f"時間區間（UTC+8）：{detail.first_seen_taipei} ～ {detail.last_seen_taipei}")

        if detail.investigable and data_dir is not None:
            st.divider()
            st.subheader("人工自訂標籤（僅存於本機 data/address_tags.json）")
            categories = list(TAG_CATEGORIES)
            default_cat_idx = (
                categories.index(detail.user_tag_category)
                if detail.user_tag_category in categories
                else 0
            )
            dlg_label = st.text_input(
                "此地址自訂標籤",
                value=detail.user_tag,
                placeholder="輸入自訂標籤（例：待查中繼錢包 A）",
                key=f"dlg_tag_label_{detail.node_id}",
            )
            dlg_cat = st.selectbox(
                "此地址標籤分類",
                categories,
                index=default_cat_idx,
                key=f"dlg_tag_cat_{detail.node_id}",
            )
            dlg_note = st.text_input(
                "此地址標籤備註（選填）",
                value=detail.user_tag_note,
                placeholder="選填人工複核備註",
                key=f"dlg_tag_note_{detail.node_id}",
            )
            tb1, tb2 = st.columns(2)
            with tb1:
                if st.button(
                    "儲存此地址標籤",
                    use_container_width=True,
                    key=f"dlg_save_tag_{detail.node_id}",
                ):
                    try:
                        upsert_address_tag(
                            data_dir,
                            address=detail.node_id,
                            label=dlg_label,
                            category=dlg_cat,
                            note=dlg_note,
                        )
                        st.rerun()
                    except ValueError as exc:
                        st.error(str(exc))
            with tb2:
                if st.button(
                    "刪除此地址標籤",
                    disabled=not bool(detail.user_tag),
                    use_container_width=True,
                    key=f"dlg_del_tag_{detail.node_id}",
                ):
                    delete_address_tag(data_dir, detail.node_id)
                    st.rerun()

        if detail.related_txs:
            st.subheader("關聯交易明細")
            st.dataframe(
                pd.DataFrame(list(detail.related_txs)),
                use_container_width=True,
                hide_index=True,
            )

        st.divider()
        if detail.investigable and st.button(
            "調查此地址",
            type="primary",
            use_container_width=True,
            key=f"investigate_btn_{detail.node_id}",
        ):
            st.session_state["pending_investigate_address"] = detail.node_id
            st.session_state["pending_investigate_chain"] = chain
            if evm_chain_id is not None:
                st.session_state["pending_investigate_evm_chain_id"] = evm_chain_id
            st.rerun()

    _dialog()


def _ensure_nav_history() -> tuple[list[PipelineResult], int]:
    raw_history = st.session_state.get("nav_history")
    history: list[PipelineResult] = (
        [r for r in raw_history if isinstance(r, PipelineResult)]
        if isinstance(raw_history, list)
        else []
    )
    raw_idx = st.session_state.get("nav_index", len(history) - 1)
    idx = raw_idx if isinstance(raw_idx, int) else len(history) - 1
    current = st.session_state.get("pipeline_result")
    if not history and isinstance(current, PipelineResult):
        history = [current]
        idx = 0
    idx = max(0, min(idx, len(history) - 1)) if history else -1
    st.session_state["nav_history"] = history
    st.session_state["nav_index"] = idx
    return history, idx


def _sync_investigated_history(history: list[PipelineResult], current_idx: int) -> None:
    """Maintain ``investigated_history`` with previously visited target addresses."""
    existing = [
        addr for addr in st.session_state.get("investigated_history", []) if isinstance(addr, str)
    ]
    seen = {a.lower() for a in existing}
    current_bundle = history[current_idx].bundle if 0 <= current_idx < len(history) else None
    current_addr = current_bundle.target_address.lower() if current_bundle is not None else ""
    for idx, res in enumerate(history):
        if idx == current_idx or res.bundle is None:
            continue
        addr = res.bundle.target_address
        if addr and addr.lower() != current_addr and addr.lower() not in seen:
            existing.append(addr)
            seen.add(addr.lower())
    st.session_state["investigated_history"] = existing


def _push_navigation_result(next_result: PipelineResult) -> None:
    """Push ``next_result`` onto the Back/Forward stack and update ``investigated_history``."""
    _record_previous_target(next_result)
    history, idx = _ensure_nav_history()
    if idx >= 0:
        history = history[: idx + 1]
    if history:
        top = history[-1]
        same_case = (
            top.bundle is not None
            and next_result.bundle is not None
            and top.bundle.case_id == next_result.bundle.case_id
            and top.bundle.target_address.lower() == next_result.bundle.target_address.lower()
            and (top.bundle.evm_chain_id or 1) == (next_result.bundle.evm_chain_id or 1)
        )
        if same_case:
            history[-1] = next_result
        else:
            history.append(next_result)
    else:
        history.append(next_result)
    new_idx = len(history) - 1
    st.session_state["nav_history"] = history
    st.session_state["nav_index"] = new_idx
    st.session_state["pipeline_result"] = next_result
    _sync_investigated_history(history, new_idx)


def _navigate_history(step: int) -> None:
    """Move ``step`` pages (-1 back / +1 forward) instantly without re-calling APIs."""
    history, idx = _ensure_nav_history()
    target_idx = idx + step
    if not (0 <= target_idx < len(history)):
        return
    target_res = history[target_idx]
    st.session_state["nav_index"] = target_idx
    st.session_state["pipeline_result"] = target_res
    _sync_investigated_history(history, target_idx)
    if target_res.bundle is not None:
        st.session_state["pending_sync_address"] = target_res.bundle.target_address
        st.session_state["pending_sync_chain"] = target_res.bundle.chain
        if target_res.bundle.evm_chain_id is not None:
            st.session_state["pending_sync_evm_chain_id"] = target_res.bundle.evm_chain_id
    st.rerun()


def _render_navigation_bar(user_tags: dict[str, AddressTag] | None = None) -> None:
    history, idx = _ensure_nav_history()
    if not history:
        return
    can_back = idx > 0
    can_forward = idx < len(history) - 1
    c_back, c_fwd, c_trail = st.columns([1.3, 1.3, 5.4])
    with c_back:
        if st.button(
            "← 回到上一頁",
            disabled=not can_back,
            use_container_width=True,
            key="nav_back_btn",
        ):
            _navigate_history(-1)
    with c_fwd:
        if st.button(
            "前進下一頁 →",
            disabled=not can_forward,
            use_container_width=True,
            key="nav_forward_btn",
        ):
            _navigate_history(1)
    with c_trail:
        st.caption(format_nav_breadcrumb(history, idx, user_tags=user_tags))


def _record_previous_target(next_result: PipelineResult) -> None:
    """Append the outgoing target address to ``investigated_history`` when hopping cases."""
    prev = st.session_state.get("pipeline_result")
    if not isinstance(prev, PipelineResult) or prev.bundle is None:
        return
    prev_addr = prev.bundle.target_address
    next_addr = next_result.bundle.target_address if next_result.bundle is not None else ""
    if not prev_addr or prev_addr.lower() == next_addr.lower():
        return
    history = list(st.session_state.get("investigated_history", []))
    if prev_addr.lower() not in {h.lower() for h in history}:
        history.append(prev_addr)
    st.session_state["investigated_history"] = history


def _execute_investigation(
    *,
    base_cfg: AppConfig,
    selected_chain: Chain,
    address: str,
    limit: int,
    upstream_hops: int = 2,
    evm_chain_id: int = 1,
    sort_order: Literal["desc", "asc"] = "desc",
    etherscan_api_key: str,
    llm_provider: str,
    llm_api_key: str,
    llm_model: str = "",
    start_tx_hash: str = "",
    case_note: str = "",
    tracked_asset: str = "ALL",
    min_amount_raw: str = "0",
    fetch_all: bool = False,
    scan_multichain: bool = False,
    is_jump: bool = False,
) -> None:
    if not address.strip():
        st.error("請輸入有效的涉案錢包地址（以太坊 EVM 或比特幣）。")
        return

    selected_chain, evm_chain_id = (
        (selected_chain, evm_chain_id)
        if is_jump
        else _resolve_effective_chain(selected_chain, address, tracked_asset, evm_chain_id)
    )

    if selected_chain == Chain.ETHEREUM and not etherscan_api_key.strip():
        st.error(
            "查詢 EVM 鏈（Ethereum 等）須先於左側「API 金鑰與 AI 模型設定」輸入您自己的 Etherscan API Key。"
        )
        return

    norm_tx_hash = ""
    if not is_jump:
        try:
            norm_tx_hash = validate_optional_tx_hash(start_tx_hash, selected_chain)
        except ValueError as exc:
            st.error(str(exc))
            return
    try:
        parse_min_amount_input(min_amount_raw)
    except ValueError as exc:
        st.error(str(exc))
        return

    try:
        runtime_cfg = load_config(
            env=build_ui_env(
                base_cfg=base_cfg,
                etherscan_api_key=etherscan_api_key,
                llm_provider=llm_provider,
                llm_api_key=llm_api_key,
                llm_model=llm_model,
                evm_chain_id=evm_chain_id if selected_chain == Chain.ETHEREUM else 1,
            )
        )
    except ConfigError as exc:
        st.error(f"API 或模型設定驗證失敗：{exc}")
        return

    sig_params = inspect.signature(run_investigation).parameters
    extra_kw: dict[str, Any] = {}
    if "fetch_all" in sig_params:
        extra_kw["fetch_all"] = fetch_all
    if "filter_zero_value" in sig_params:
        extra_kw["filter_zero_value"] = True
    if "lookup_first_seen" in sig_params:
        extra_kw["lookup_first_seen"] = True
    if "upstream_hops" in sig_params:
        extra_kw["upstream_hops"] = upstream_hops
    if "sort_order" in sig_params:
        extra_kw["sort_order"] = sort_order
    if "intake_notes" in sig_params:
        extra_kw["intake_notes"] = build_intake_notes(
            case_note=case_note,
            anchor_tx_hash=norm_tx_hash,
            tracked_asset=tracked_asset,
        )

    t0 = time.perf_counter()
    if hasattr(st, "status"):
        with st.status("正在執行鏈上金流分析...", expanded=True) as status_box:

            def _on_stage(stage_text: str) -> None:
                status_box.write(stage_text)
                status_box.update(label=stage_text)

            new_result = run_investigation(
                selected_chain,
                address.strip(),
                runtime_cfg,
                limit=limit,
                on_stage=_on_stage,
                **extra_kw,
            )
            elapsed = time.perf_counter() - t0
            status_box.update(
                label=f"分析完成（共 {elapsed:.1f} 秒）",
                state="complete",
                expanded=False,
            )
    else:
        with st.spinner("正在擷取交易並執行規則偵測與證據核對..."):
            new_result = run_investigation(
                selected_chain,
                address.strip(),
                runtime_cfg,
                limit=limit,
                **extra_kw,
            )
    _push_navigation_result(new_result)
    if scan_multichain and selected_chain == Chain.ETHEREUM and new_result.bundle is not None:
        _run_multichain_quick_scan(
            new_result.bundle.target_address,
            base_cfg=base_cfg,
            etherscan_api_key=etherscan_api_key,
            free_tier_only=True,
        )


def _run_multichain_quick_scan(
    address: str,
    *,
    base_cfg: AppConfig,
    etherscan_api_key: str,
    free_tier_only: bool = True,
) -> list[EvmChainProbeHit] | None:
    """Execute Etherscan V2 multi-chain activity probe and cache results in session_state."""
    if not etherscan_api_key.strip():
        st.error(
            "執行 EVM 同地址多鏈快篩須先於左側「API 金鑰與 AI 模型設定」輸入 Etherscan API Key。"
        )
        return None
    try:
        scan_cfg = load_config(
            env=build_ui_env(
                base_cfg=base_cfg,
                etherscan_api_key=etherscan_api_key,
                llm_provider="none",
                llm_api_key="",
                evm_chain_id=1,
            )
        )
    except ConfigError as exc:
        st.error(f"多鏈快篩設定驗證失敗：{exc}")
        return None

    try:
        if hasattr(st, "status"):
            with st.status("正在快篩多條 EVM 公鏈活動紀錄...", expanded=True) as scan_box:

                def _on_prog(idx: int, total: int, spec: EvmChainSpec) -> None:
                    msg = f"快篩 ({idx}/{total})：{spec.display_name}"
                    scan_box.write(msg)
                    scan_box.update(label=msg)

                hits = scan_evm_multichain_activity(
                    address,
                    scan_cfg,
                    free_tier_only=free_tier_only,
                    on_progress=_on_prog,
                )
                active_n = sum(1 for h in hits if h.has_activity)
                scan_box.update(
                    label=f"多鏈快篩完成：已掃描 {len(hits)} 條 EVM 鏈，其中 {active_n} 條發現公開交易紀錄",
                    state="complete",
                    expanded=False,
                )
        else:
            with st.spinner("正在快篩多條 EVM 公鏈活動紀錄..."):
                hits = scan_evm_multichain_activity(
                    address,
                    scan_cfg,
                    free_tier_only=free_tier_only,
                )
    except (ConfigError, IngestError) as exc:
        st.error(f"EVM 多鏈快篩執行失敗：{exc}")
        return None

    cache = dict(st.session_state.get("multichain_scan_cache", {}))
    cache[address.strip().lower()] = hits
    st.session_state["multichain_scan_cache"] = cache
    return hits


def _render_semantic_retrieval_section(
    *,
    result: PipelineResult,
    base_cfg: AppConfig | None,
    llm_provider: str,
    llm_api_key: str,
) -> None:
    if result.bundle is None or base_cfg is None:
        return
    case_id = result.bundle.case_id
    st.divider()
    st.subheader("AML 參考指引與歷史相似案件檢索（Embedding + Reranker）")
    st.caption(
        "僅使用向量檢索與語意重排序比對本機 AML 參考指引及已保存歷史案件供專責人員複核，"
        "不影響規則引擎分數、確定性偵測與證據核對結果。"
    )

    if st.button(
        "檢索相關 AML 指引與相似歷史案件",
        key=f"semantic_retrieve_{case_id}",
    ):
        if llm_provider == "none" or not llm_api_key.strip():
            st.warning("請先於左側選擇支援向量檢索之提供者（例如 iai）並輸入您的 API Key。")
        else:
            try:
                runtime_cfg = load_config(
                    env=build_ui_env(
                        base_cfg=base_cfg,
                        etherscan_api_key="",
                        llm_provider=llm_provider,
                        llm_api_key=llm_api_key,
                    )
                )
                with st.spinner("正在透過 Embedding 與 Reranker 檢索本機指引與相似歷史案件..."):
                    summary = retrieve_case_references(result, runtime_cfg)
                cache = dict(st.session_state.get("retrieval_by_case", {}))
                cache[case_id] = summary
                st.session_state["retrieval_by_case"] = cache
            except ConfigError as exc:
                st.error(f"語意檢索失敗：{exc}")

    cached_map = st.session_state.get("retrieval_by_case", {})
    cached_summary: object = cached_map.get(case_id) if isinstance(cached_map, dict) else None
    if not isinstance(cached_summary, RetrievalSummary):
        return

    rerank_desc = (
        f" ＋ 重排模型：{cached_summary.reranker_model}"
        if cached_summary.used_reranker and cached_summary.reranker_model
        else "（僅向量餘弦排序）"
    )
    st.caption(f"向量模型：{cached_summary.embedding_model}{rerank_desc}")
    st.caption(f"檢索特徵摘要：{cached_summary.query_text}")
    for warn in cached_summary.warnings:
        st.info(warn)

    aml_rows = build_retrieval_rows(cached_summary.aml_matches)
    if aml_rows:
        st.write("**最相關 AML 參考指引（供人工複核參考，非正式法規認定）**")
        st.dataframe(pd.DataFrame(aml_rows), use_container_width=True, hide_index=True)

    case_rows = build_retrieval_rows(cached_summary.case_matches)
    if case_rows:
        st.write("**最相似本機歷史案件（data/cases/）**")
        st.dataframe(pd.DataFrame(case_rows), use_container_width=True, hide_index=True)
    else:
        st.info("本機尚無其他已保存歷史案件可供語意比對。")


def _render_watchlist_and_poison_section(
    bundle: CaseBundle,
    forensics: ForensicsAnalysis,
    *,
    data_dir: Path | None,
    user_tags: dict[str, AddressTag] | None,
) -> None:
    st.divider()
    st.subheader("離線公開制裁與觀察清單比對（OFAC SDN ＋ 本機自訂清單）")
    if forensics.watchlist_hits:
        st.warning(
            f"注意：本案檢出 {len(forensics.watchlist_hits)} 筆地址命中離線公開制裁或觀察清單，"
            "請專責人員執行強化盡職調查（EDD）與人工複核（系統不自動認定）。"
        )
        st.dataframe(
            pd.DataFrame(build_watchlist_hit_rows(forensics.watchlist_hits, user_tags=user_tags)),
            use_container_width=True,
            hide_index=True,
        )
    else:
        st.caption(
            f"已離線比對 {forensics.checked_watchlist_count} 筆同鏈公開制裁／本機觀察清單地址，未發現命中。"
        )

    with st.expander("管理本機觀察清單與檢視內建 OFAC SDN 公開清單（純離線比對，零外部連線）"):
        ofac_entries = [e for e in load_ofac_watchlist() if e.chain == bundle.chain.value]
        if ofac_entries:
            st.caption(
                f"內建美國財政部 OFAC SDN 公開清單（{bundle.chain.value}，共 {len(ofac_entries)} 筆）："
            )
            st.dataframe(
                pd.DataFrame(build_custom_watchlist_rows(ofac_entries)),
                use_container_width=True,
                hide_index=True,
            )
        if data_dir is not None:
            st.write("**新增或移除本機自訂觀察地址（保存於 data/custom_watchlist.json）**")
            wl_raw = st.text_area(
                "輸入觀察地址（可換行或以逗號分隔多筆）",
                placeholder="0x... 或 bc1q... / 1...",
                key=f"wl_add_addrs_{bundle.case_id}",
            )
            wl_desc = st.text_input(
                "觀察清單來源／複核備註",
                value="本機人工匯入觀察地址（供專責人員複核）",
                key=f"wl_add_desc_{bundle.case_id}",
            )
            wc1, wc2 = st.columns(2)
            with wc1:
                if st.button("匯入至本機觀察清單", key=f"wl_add_btn_{bundle.case_id}"):
                    try:
                        added = add_custom_watchlist_addresses(
                            data_dir,
                            chain=bundle.chain,
                            raw_addresses_text=wl_raw,
                            designation=wl_desc,
                        )
                        st.success(f"已更新本機觀察清單（新增 {added} 筆地址）。")
                        st.rerun()
                    except ValueError as exc:
                        st.error(str(exc))
            with wc2:
                del_wl_addr = st.text_input(
                    "欲移除之本機觀察地址",
                    placeholder="貼上欲移除之單一地址",
                    key=f"wl_del_addr_{bundle.case_id}",
                )
                if st.button("移除本機觀察地址", key=f"wl_del_btn_{bundle.case_id}"):
                    if delete_custom_watchlist_address(data_dir, del_wl_addr):
                        st.success("已自本機觀察清單移除該地址。")
                        st.rerun()
                    else:
                        st.info("本機自訂觀察清單中找不到該地址。")

            custom_entries = load_custom_watchlist(data_dir)
            if custom_entries:
                st.caption(f"本機自訂觀察清單（共 {len(custom_entries)} 筆）：")
                st.dataframe(
                    pd.DataFrame(build_custom_watchlist_rows(custom_entries)),
                    use_container_width=True,
                    hide_index=True,
                )

    st.divider()
    st.subheader("疑似手續費母錢包打氣（Gas-Fee Seeding 啟發式偵測）")
    if forensics.gas_seeding_alerts:
        st.warning(
            f"檢出 {len(forensics.gas_seeding_alerts)} 筆「先收受外部小額原生礦工費 → 隨即轉出大額代幣」之手續費打氣特徵（PROVISIONAL）："
        )
        st.dataframe(
            pd.DataFrame(build_gas_seeding_rows(forensics.gas_seeding_alerts, user_tags=user_tags)),
            use_container_width=True,
            hide_index=True,
        )
    else:
        st.caption("本查詢範圍內未檢出明顯之外部小額礦工費打氣後立即轉出代幣特徵。")

    st.divider()
    st.subheader("地址投毒與零元／粉塵轉帳雜訊偵測（Address Poisoning / Dusting）")
    if forensics.dust_poison_alerts:
        st.warning(
            f"偵測到 {len(forensics.dust_poison_alerts)} 項零元移轉、極小額粉塵或疑似首尾同碼投毒提示（PROVISIONAL）；"
            "可至「交易明細與多維過濾」分頁勾選一鍵濾除雜訊。"
        )
        st.dataframe(
            pd.DataFrame(build_dust_poison_rows(forensics.dust_poison_alerts)),
            use_container_width=True,
            hide_index=True,
        )
    else:
        st.caption("本查詢範圍內未檢出零元移轉、極小額粉塵或首尾同碼模仿地址。")


def _render_crosschain_bridge_and_scan_section(
    bundle: CaseBundle,
    forensics: ForensicsAnalysis,
    *,
    base_cfg: AppConfig | None,
    etherscan_api_key: str,
    user_tags: dict[str, AddressTag] | None,
) -> None:
    """Render offline bridge contract screening and live Etherscan V2 multi-chain quick-scan."""
    if bundle.chain != Chain.ETHEREUM:
        return

    st.divider()
    st.subheader("公開跨鏈橋合約互動檢核與 EVM 同地址多鏈快篩")
    if forensics.bridge_alerts:
        st.warning(
            f"注意：本案檢出 {len(forensics.bridge_alerts)} 組與官方公開跨鏈橋合約之互動紀錄，"
            "資金可能涉及跨鏈轉出或轉入，建議搭配下方「同地址多鏈快篩」或切換目標鏈續追。"
        )
        st.dataframe(
            pd.DataFrame(build_bridge_alert_rows(forensics.bridge_alerts, user_tags=user_tags)),
            use_container_width=True,
            hide_index=True,
        )
        hop_peers: dict[int, str] = {}
        current_id = bundle.evm_chain_id or 1
        for br in forensics.bridge_alerts:
            if br.peer_chain_id > 0 and br.peer_chain_id != current_id:
                hop_peers.setdefault(br.peer_chain_id, br.peer_network)
        if hop_peers:
            hop_cols = st.columns(min(len(hop_peers), 3))
            for idx, (peer_cid, peer_name) in enumerate(hop_peers.items()):
                with hop_cols[idx % len(hop_cols)]:
                    if st.button(
                        f"切換至 {peer_name} 續追此地址",
                        key=f"bridge_hop_{bundle.case_id}_{peer_cid}",
                        use_container_width=True,
                    ):
                        st.session_state["pending_investigate_address"] = bundle.target_address
                        st.session_state["pending_investigate_chain"] = Chain.ETHEREUM
                        st.session_state["pending_investigate_evm_chain_id"] = peer_cid
                        st.rerun()
    else:
        st.caption(
            f"已離線比對 {forensics.checked_bridge_count} 筆同鏈官方公開跨鏈橋合約，未檢出直接互動。"
        )

    with st.expander("檢視內建官方公開跨鏈橋合約清單（純離線比對，零外部連線）", expanded=False):
        bridge_entries = load_evm_bridges()
        if bridge_entries:
            st.caption(f"內建各公鏈官方文件驗證之標準跨鏈橋合約（共 {len(bridge_entries)} 筆）：")
            st.dataframe(
                pd.DataFrame(build_bridge_catalog_rows(bridge_entries)),
                use_container_width=True,
                hide_index=True,
            )

    st.write("**EVM 同地址多鏈活動快篩（Etherscan API V2）**")
    st.caption(
        "由於 EVM 相容鏈共用同一組 0x 錢包地址格式，可一鍵快篩此地址於 Ethereum、Polygon PoS、"
        "Arbitrum One、Linea、Scroll、Mantle 等公鏈是否留有公開交易足跡。"
    )
    mc_col1, mc_col2 = st.columns(2)
    with mc_col1:
        include_paid = st.checkbox(
            "一併探測需付費金鑰之 EVM 鏈（BSC／Base／OP／Avalanche）",
            value=False,
            key=f"mc_include_paid_{bundle.case_id}",
        )
    with mc_col2:
        if (
            st.button(
                "執行同地址多鏈快篩",
                key=f"mc_scan_btn_{bundle.case_id}",
                use_container_width=True,
            )
            and base_cfg is not None
        ):
            _run_multichain_quick_scan(
                bundle.target_address,
                base_cfg=base_cfg,
                etherscan_api_key=etherscan_api_key,
                free_tier_only=not bool(include_paid),
            )

    raw_cache = st.session_state.get("multichain_scan_cache", {})
    cached_hits = (
        raw_cache.get(bundle.target_address.lower()) if isinstance(raw_cache, dict) else None
    )
    if isinstance(cached_hits, list) and cached_hits:
        active_chain_id = bundle.evm_chain_id or 1
        active_hits = [h for h in cached_hits if h.has_activity]
        other_active = [h for h in active_hits if h.chain_id != active_chain_id]
        st.info(
            f"快篩摘要：已掃描 {len(cached_hits)} 條 EVM 公鏈，共於 {len(active_hits)} 條鏈發現公開交易紀錄"
            + (
                f"（除目前鏈外，另發現 {len(other_active)} 條跨鏈活動足跡）。"
                if other_active
                else "（其他受測公鏈無近期公開紀錄）。"
            )
        )
        st.dataframe(
            pd.DataFrame(build_multichain_scan_rows(cached_hits, active_chain_id=active_chain_id)),
            use_container_width=True,
            hide_index=True,
        )
        if other_active:
            st.caption("點擊下方按鈕即可直接切換至該鏈對同一地址執行完整金流分析與圖譜繪製：")
            jump_cols = st.columns(min(len(other_active), 3))
            for idx, hit in enumerate(other_active):
                with jump_cols[idx % len(jump_cols)]:
                    if st.button(
                        f"切換至 {hit.display_name} 深入分析",
                        key=f"mc_hop_{bundle.case_id}_{hit.chain_id}",
                        use_container_width=True,
                    ):
                        st.session_state["pending_investigate_address"] = bundle.target_address
                        st.session_state["pending_investigate_chain"] = Chain.ETHEREUM
                        st.session_state["pending_investigate_evm_chain_id"] = hit.chain_id
                        st.rerun()


def _render_timeline_and_exposure_tab(
    bundle: CaseBundle,
    forensics: ForensicsAnalysis,
    *,
    user_tags: dict[str, AddressTag] | None,
    tracked_asset: str = "",
) -> None:
    st.subheader("時間軸／資金流速時序圖（Timeline / Burst Chart，UTC+8）")
    gran_map: dict[str, TimelineGranularity] = {
        "自動依時間跨度選擇": "auto",
        "每 15 分鐘": "15m",
        "每小時": "1h",
        "每日": "1d",
    }
    assets = list_case_assets(bundle)
    tc1, tc2 = st.columns(2)
    with tc1:
        gran_label = st.selectbox(
            "時序統計區間粒度",
            list(gran_map.keys()),
            key=f"tl_gran_{bundle.case_id}",
        )
    with tc2:
        tl_index = assets.index(tracked_asset) if tracked_asset in assets else 0
        focus_asset = st.selectbox(
            "時段金額明細統計幣別",
            assets if assets else ["-"],
            index=tl_index,
            key=f"tl_asset_{bundle.case_id}",
        )

    tl_view = build_timeline_view(
        bundle,
        granularity=gran_map.get(gran_label, "auto"),
        focus_asset=focus_asset,
    )
    if tl_view.chart_rows:
        st.caption(
            f"目前採用：{tl_view.granularity_label} ｜ "
            f"**最高密集爆發時段：{tl_view.peak_bucket}（單區間 {tl_view.peak_tx_count} 筆交易）**"
        )
        if tl_view.unconfirmed_count > 0:
            st.caption(
                f"註：另有 {tl_view.unconfirmed_count} 筆未確認交易尚無區塊時間，未納入時序柱狀圖。"
            )
        chart_df = pd.DataFrame(list(tl_view.chart_rows)).set_index("時段（UTC+8）")
        st.bar_chart(chart_df)
        st.dataframe(
            pd.DataFrame(list(tl_view.table_rows)), use_container_width=True, hide_index=True
        )
    else:
        st.info("本案交易尚無已確認區塊時間可供繪製時間軸柱狀圖。")

    st.divider()
    st.subheader("資金比例追蹤（按金額比例法 Proportional / Haircut，純 Decimal 計算）")
    st.caption(
        "計算各上下游對手佔目標地址轉入／轉出總池之精確比例；"
        "比特幣採 UTXO 輸入輸出金額比例推導（非一對一直接邊）。"
    )
    if forensics.inbound_shares:
        st.write("**上游資金來源比例佔比（Inbound Share %）**")
        st.dataframe(
            pd.DataFrame(build_flow_share_rows(forensics.inbound_shares, user_tags=user_tags)),
            use_container_width=True,
            hide_index=True,
        )
    else:
        st.caption("本查詢範圍內無非自身之上游轉入紀錄。")

    if forensics.outbound_shares:
        st.write("**下游資金去向比例佔比（Outbound Share %）**")
        st.dataframe(
            pd.DataFrame(build_flow_share_rows(forensics.outbound_shares, user_tags=user_tags)),
            use_container_width=True,
            hide_index=True,
        )
    else:
        st.caption("本查詢範圍內無非自身之下游轉出紀錄。")

    if forensics.downstream_2hop_shares:
        st.write("**二跳下游比例延伸追蹤（2-Hop Proportional Exposure）**")
        st.dataframe(
            pd.DataFrame(
                build_flow_share_rows(
                    forensics.downstream_2hop_shares,
                    user_tags=user_tags,
                    include_via=True,
                )
            ),
            use_container_width=True,
            hide_index=True,
        )

    st.divider()
    st.subheader("BTC 多輸入同源啟發式聚類（Common-Input-Ownership，排除疑似 CoinJoin）")
    if bundle.chain == Chain.BITCOIN:
        if forensics.btc_clusters:
            st.caption(
                "以下群組依多輸入共同簽章啟發式推導（PROVISIONAL），僅供複核參考，不代表真實身分認定："
            )
            st.dataframe(
                pd.DataFrame(build_btc_cluster_rows(forensics.btc_clusters, user_tags=user_tags)),
                use_container_width=True,
                hide_index=True,
            )
        else:
            st.info("本查詢範圍內未發現符合多輸入共同簽章啟發式之地址群組。")

        if forensics.suspected_coinjoins:
            st.warning(
                f"偵測到 {len(forensics.suspected_coinjoins)} 筆疑似 CoinJoin 多方等額輸出交易，已自動排除於同源聚類外："
            )
            st.dataframe(
                pd.DataFrame(build_coinjoin_rows(forensics.suspected_coinjoins)),
                use_container_width=True,
                hide_index=True,
            )
    else:
        st.caption(
            "註：Ethereum 為帳號模型（Account Model），不適用比特幣 UTXO 多輸入同源啟發式聚類。"
        )


def _render_filtered_transactions_tab(
    bundle: CaseBundle,
    forensics: ForensicsAnalysis,
    *,
    user_tags: dict[str, AddressTag] | None,
    filters: GlobalFilterSettings | None = None,
    tracked_asset: str = "",
    after_utc: Any = None,
) -> None:
    st.subheader("多維度交易過濾與佐證明細（UTC+8）")
    active_filters = filters if filters is not None else GlobalFilterSettings()
    all_assets = list_case_assets(bundle)
    default_assets = [tracked_asset] if tracked_asset in all_assets else all_assets
    dir_map: dict[str, DirectionFilter] = {
        "全部方向": "all",
        "僅轉入目標地址（Inbound）": "inbound",
        "僅自目標地址轉出（Outbound）": "outbound",
        "周邊對手互轉（Other Hop）": "other",
    }

    fc1, fc2, fc3, fc4 = st.columns([2.2, 1.8, 1.4, 2.0])
    with fc1:
        assets_key = f"flt_assets_{bundle.case_id}"
        asset_kw: dict[str, Any] = (
            {} if assets_key in st.session_state else {"default": default_assets}
        )
        chosen_assets = st.multiselect(
            "篩選幣別",
            all_assets,
            key=assets_key,
            **asset_kw,
        )
    with fc2:
        dir_label = st.selectbox(
            "交易方向",
            list(dir_map.keys()),
            key=f"flt_dir_{bundle.case_id}",
        )
    with fc3:
        min_amt_raw = st.text_input(
            "最低金額門檻",
            value=active_filters.min_amount_raw or "0",
            key=f"flt_min_amt_{bundle.case_id}",
        )
    with fc4:
        hide_noisy = st.checkbox(
            f"濾除零元／粉塵／疑似投毒（{len(forensics.noisy_tx_keys)} 筆）",
            value=active_filters.hide_noise,
            key=f"flt_hide_noise_{bundle.case_id}",
        )

    try:
        min_amt = parse_min_amount_input(min_amt_raw)
    except ValueError as exc:
        st.error(str(exc))
        min_amt = Decimal(0)

    if after_utc is not None:
        st.caption(
            "已套用「僅顯示起始交易時間點（含）之後續金流」："
            f"{after_utc.astimezone(_TAIPEI_DISPLAY_TZ).strftime('%Y-%m-%d %H:%M:%S UTC+8')} 之後"
        )
    filtered_txs = filter_case_transactions(
        bundle,
        selected_assets=chosen_assets,
        direction=dir_map.get(dir_label, "all"),
        min_amount=min_amt,
        hide_zero_value=True,
        hide_noisy=hide_noisy,
        noisy_tx_keys=forensics.noisy_tx_keys,
        after_utc=after_utc,
    )
    if len(filtered_txs) != len(bundle.transactions):
        st.info(
            f"目前依篩選條件顯示 **{len(filtered_txs)} / {len(bundle.transactions)}** 筆交易"
            "（註：案件整體風險分數與 STR 初審草稿仍涵蓋未過濾之全數交易）。"
        )
    filtered_bundle = bundle.model_copy(update={"transactions": filtered_txs})
    tx_rows = build_transactions_rows(filtered_bundle, user_tags=user_tags)
    if tx_rows:
        st.dataframe(pd.DataFrame(tx_rows), use_container_width=True, hide_index=True)
    else:
        st.info("符合目前過濾條件之交易為 0 筆，請放寬篩選條件。")


def _render_case_qa_tab(
    result: PipelineResult,
    forensics: ForensicsAnalysis,
    *,
    base_cfg: AppConfig | None,
    llm_provider: str,
    llm_api_key: str,
    llm_model: str,
) -> None:
    if result.bundle is None or base_cfg is None:
        return
    case_id = result.bundle.case_id
    st.subheader("互動式案件統計追問（確定性程式計算 ＋ 證據核對閘門）")
    st.caption(
        "所有加總金額、對手比例與密集時段皆由確定性程式精確算出（無啟用 LLM 時亦可完整查詢）；"
        "若啟用 LLM 輔助敘述，其輸出必經逐筆 TxHash 證據核對後才顯示。"
    )

    triggered_question: str | None = None
    p_cols = st.columns(2)
    for idx, preset_q in enumerate(PRESET_QA_QUESTIONS):
        with p_cols[idx % 2]:
            if st.button(preset_q, use_container_width=True, key=f"qa_preset_{case_id}_{idx}"):
                triggered_question = preset_q

    custom_q = st.text_input(
        "或輸入自訂案件問題",
        placeholder="例：列出本案前五大轉出對手與單筆最大交易",
        key=f"qa_custom_input_{case_id}",
    )
    if st.button("執行案件追問", type="primary", key=f"qa_submit_btn_{case_id}"):
        triggered_question = custom_q

    if triggered_question is not None:
        try:
            eff_provider = (
                llm_provider if (llm_provider != "none" and llm_api_key.strip()) else "none"
            )
            runtime_cfg = load_config(
                env=build_ui_env(
                    base_cfg=base_cfg,
                    etherscan_api_key="",
                    llm_provider=eff_provider,
                    llm_api_key=llm_api_key if eff_provider != "none" else "",
                    llm_model=llm_model if eff_provider != "none" else "",
                )
            )
            with st.spinner("正在計算確定性統計並核對案件證據..."):
                qa_resp = answer_case_question(
                    triggered_question,
                    result,
                    forensics,
                    runtime_cfg,
                )
            qa_map = dict(st.session_state.get("qa_history_by_case", {}))
            existing_list = list(qa_map.get(case_id, []))
            existing_list.insert(0, qa_resp)
            qa_map[case_id] = existing_list[:8]
            st.session_state["qa_history_by_case"] = qa_map
        except (ConfigError, ValueError) as exc:
            st.error(f"案件追問無法執行：{exc}")

    qa_store = st.session_state.get("qa_history_by_case", {})
    case_qa_list = qa_store.get(case_id, []) if isinstance(qa_store, dict) else []
    for item in case_qa_list:
        if not isinstance(item, CaseQAResponse):
            continue
        st.divider()
        st.write(f"**問題：{item.question}**")
        st.info(f"[確定性程式統計] {item.deterministic_summary_zh}")
        if item.stats_rows:
            st.dataframe(
                pd.DataFrame(list(item.stats_rows)), use_container_width=True, hide_index=True
            )
        st.caption(item.llm_status_zh)
        if item.verified_llm_answer_zh:
            st.success(f"[已核對 AI 輔助說明] {item.verified_llm_answer_zh}")
            if item.verified_tx_hashes:
                st.caption(f"核對通過之佐證 TxHash：{', '.join(item.verified_tx_hashes)}")
        elif item.needs_human_review:
            st.warning(item.llm_status_zh)


def _render_evidence_pack_tab(
    result: PipelineResult,
    forensics: ForensicsAnalysis,
    *,
    user_tags: dict[str, AddressTag] | None,
) -> None:
    st.subheader("STR 初審草稿 PDF 與標準化數位證據包（供人工複核與呈報附卷）")
    st.caption(
        "本系統不自動核定、不自動送件；提供欄位對照之初審草稿 PDF、Excel 相容 UTF-8 BOM CSV 明細表，"
        "以及符合數位證物同一性精神之 SHA-256 雜湊校驗清單。"
    )
    if result.report_pdf_path and Path(result.report_pdf_path).is_file():
        pdf_bytes = Path(result.report_pdf_path).read_bytes()
        st.download_button(
            label="下載 STR 初審草稿 PDF",
            data=pdf_bytes,
            file_name=Path(result.report_pdf_path).name,
            mime="application/pdf",
        )
    else:
        st.warning("PDF 初審草稿不可用，請確認系統是否已安裝 WeasyPrint 所需 Pango 函式庫。")

    pkg = build_evidence_package(result, forensics, user_tags=user_tags)
    st.divider()
    st.subheader("標準化數位證據附表與 SHA-256 證物校驗清單")
    dc1, dc2, dc3, dc4 = st.columns(4)
    with dc1:
        st.download_button(
            label="下載交易佐證明細 CSV",
            data=pkg.transactions_csv_bytes,
            file_name=pkg.transactions_csv_name,
            mime="text/csv",
        )
    with dc2:
        st.download_button(
            label="下載態樣與鑑識警示 CSV",
            data=pkg.alerts_csv_bytes,
            file_name=pkg.alerts_csv_name,
            mime="text/csv",
        )
    with dc3:
        st.download_button(
            label="下載 SHA-256 校驗清單 (.txt)",
            data=pkg.manifest_txt_bytes,
            file_name=pkg.manifest_txt_name,
            mime="text/plain",
        )
    with dc4:
        st.download_button(
            label="一鍵下載完整數位證據包 (.zip)",
            data=pkg.zip_bytes,
            file_name=pkg.zip_name,
            mime="application/zip",
        )

    st.dataframe(
        pd.DataFrame(build_digest_rows(pkg.digests)),
        use_container_width=True,
        hide_index=True,
    )
    with st.expander("檢視 SHA-256 數位證物校驗清單原文"):
        st.code(pkg.manifest_txt, language=None)


def _render_dynamic_behavior_section(
    result: PipelineResult,
    radar: BehavioralRadarSummary,
    *,
    render_top_alerts: bool = False,
) -> None:
    if render_top_alerts:
        for f in result.findings:
            if f.pattern == "baseline_spike_taint":
                st.error(
                    "【高風險紅色警示】疑似基準線突變且上游涉混幣／高風險觀察地址（待人工複核）｜"
                    f"幣別 {f.params.get('asset')} 過去 30 日均額 {f.params.get('baseline_avg_amount')} → "
                    f"近期單筆暴增至 {f.params.get('spike_amount')}（{f.params.get('spike_ratio')} 倍），"
                    f"且往上追溯第 {f.params.get('taint_hops')} 層發現關聯來源 "
                    f"{f.params.get('taint_source_address')}（{f.params.get('taint_source_label')}）。"
                    f"風險加權 +{f.score_contribution} 分，污染路徑已於資金圖譜標紅。"
                )
            elif f.pattern == "fresh_wallet_throughput":
                age_sec = int(f.params.get("wallet_age_seconds", 0))
                age_hr = (Decimal(age_sec) / Decimal(3600)).quantize(
                    Decimal("0.01"), rounding=ROUND_HALF_UP
                )
                st.error(
                    "【免洗新錢包異常雷達】疑似零歷史新錢包＋大額吞吐異常（待人工複核）｜"
                    f"錢包創立（首筆交易）距最新交易僅 {age_hr} 小時（<= {f.params.get('max_wallet_age_hours', 24)} 小時），"
                    f"即發生高額 {f.params.get('asset_group')} 吞吐共 {f.params.get('throughput_amount')} "
                    f"（風險加權 +{f.score_contribution} 分）。"
                )
            elif f.pattern == "baseline_spike":
                st.warning(
                    "【動態基準線突變提示】疑似 30 日行為基準線單筆金額暴增（待人工複核）｜"
                    f"幣別 {f.params.get('asset')} 過去 30 日均額 {f.params.get('baseline_avg_amount')} → "
                    f"近期單筆暴增至 {f.params.get('spike_amount')}（{f.params.get('spike_ratio')} 倍，"
                    f"風險加權 +{f.score_contribution} 分）。"
                )
        return

    st.divider()
    st.subheader("動態行為特徵偵測雷達（新錢包帳齡 × 30 日基準線 × 多層上游污點溯源）")
    st.caption(format_wallet_age_summary(radar))
    if radar.upstream_taint is not None:
        taint = radar.upstream_taint
        st.error(
            f"上游污點溯源提示：於第 {taint.hop_count} 層上游檢出高風險／混幣關聯來源 "
            f"{taint.source_address}（{taint.source_label}）｜"
            f"傳遞路徑：{' → '.join(taint.path_addresses)}（供專責人員複核，非自動認定）。"
        )
    else:
        st.caption("上游污點溯源：目前涵蓋之上游層級內未檢出混幣器或離線觀察清單關聯來源。")

    baseline_rows = build_behavioral_baseline_rows(radar)
    if baseline_rows:
        st.dataframe(pd.DataFrame(baseline_rows), use_container_width=True, hide_index=True)


def _render_benchmark_walkthrough_banner(bench: BenchmarkLoadResult) -> None:
    """Render step-by-step fund-flow motivation guide and Ground-Truth self-check table."""
    spec = bench.spec
    if bench.all_checks_passed:
        st.success(
            f"【標竿驗證案例｜系統自我檢核全數通過】{spec.display_title} — "
            "所有預期偵測規則、手續費打氣提示、離線清單比對與確定性證據核對（Grounding）100% 吻合。"
        )
    else:
        st.warning(f"【標竿驗證案例】{spec.display_title}（部分檢核項目待確認）")

    st.info(spec.narrative_zh)
    st.caption(f"資料來源與合規聲明：{spec.data_origin_notice}")

    with st.expander(
        "展開檢視：逐跳金流成因導覽（為什麼錢會這樣流？）＆ 系統標準答案驗證表", expanded=True
    ):
        step_rows = [
            {
                "階段": s.step_no,
                "鏈上行為階段": s.stage_title,
                "金流軌跡摘要": s.flow_summary,
                "為什麼要這樣轉？（實務原因白話解說）": s.why_it_moves,
            }
            for s in spec.walkthrough_steps
        ]
        st.write("**1. 逐跳金流因果拆解（對應「資金流向圖譜」分頁之角色標籤節點）**")
        st.dataframe(pd.DataFrame(step_rows), use_container_width=True, hide_index=True)

        st.write("**2. 系統正確性自我驗證表（Expected Ground Truth vs. 系統即時運算結果）**")
        st.dataframe(
            pd.DataFrame(list(bench.verification_rows)),
            use_container_width=True,
            hide_index=True,
        )


def _render_result(
    result: PipelineResult,
    *,
    base_cfg: AppConfig | None = None,
    etherscan_api_key: str = "",
    llm_provider: str = "none",
    llm_api_key: str = "",
    llm_model: str = "",
    user_tags: dict[str, AddressTag] | None = None,
    filters: GlobalFilterSettings | None = None,
) -> None:
    bench_map = st.session_state.get("benchmark_by_case_id", {})
    active_bench: BenchmarkLoadResult | None = None
    if result.bundle is not None and isinstance(bench_map, dict):
        candidate_bench = bench_map.get(result.bundle.case_id)
        if isinstance(candidate_bench, BenchmarkLoadResult):
            active_bench = candidate_bench

    effective_tags = (
        merge_demo_and_user_tags(user_tags, active_bench.demo_tags)
        if active_bench is not None
        else user_tags
    )

    _render_navigation_bar(user_tags=effective_tags)

    if result.status == "failed":
        st.error("本次查詢無法完成，請檢視下列錯誤說明：")
        for warn in result.warnings:
            st.warning(warn)
        return

    if result.status == "degraded":
        st.warning("本次分析處於降級狀態（部分項目受限或待人工複核），詳見下方提示。")
    for warn in result.warnings:
        st.info(warn)

    bundle = result.bundle
    if bundle is None:
        st.warning("未取得案件交易資料。")
        return

    data_dir = base_cfg.data_dir if base_cfg is not None else None
    forensics = analyze_case_forensics(bundle, data_dir=data_dir)
    radar = analyze_behavioral_radar(bundle, data_dir=data_dir)

    cov = format_coverage_summary(bundle)
    st.caption(f"查詢網路：{format_chain_display(bundle)}")
    active_filters = filters if filters is not None else GlobalFilterSettings()
    intake_meta = parse_intake_notes(bundle.coverage.notes)
    anchor_status = (
        evaluate_anchor_tx(bundle, intake_meta.anchor_tx_hash)
        if intake_meta.anchor_tx_hash
        else None
    )
    if intake_meta.case_note or intake_meta.tracked_asset or intake_meta.anchor_tx_hash:
        st.info(
            f"報案案號／案件備註：{intake_meta.case_note or '-'} ｜ "
            f"追蹤幣種：{intake_meta.tracked_asset or '全部幣種'} ｜ "
            f"起始交易雜湊值：{intake_meta.anchor_tx_hash or '-'}"
        )
    if anchor_status is not None:
        if anchor_status.found:
            st.success(
                f"已於本次擷取範圍內定位起始交易（{anchor_status.anchor_time_taipei}，"
                f"{anchor_status.amount_summary}）；自該筆交易時間點起共有 "
                f"{anchor_status.post_anchor_tx_count} 筆交易。"
            )
        else:
            st.warning(
                "起始交易雜湊值未出現於目前擷取範圍內（可能超出單次筆數上限或時間窗）；"
                "請展開「深入追蹤與過濾門檻」調整「交易時間窗方向」或「單次擷取交易筆數上限」後重新分析。"
            )
    after_cutoff = (
        anchor_status.anchor_time_utc
        if (active_filters.after_anchor and anchor_status is not None and anchor_status.found)
        else None
    )
    if any(n.startswith("window_order=asc") for n in cov.notes):
        st.info(
            "目前檢視模式：首筆／案發初期交易視窗（sort=asc，由錢包創立首筆交易往後擷取，可避開事後垃圾空投與粉塵干擾）。"
        )
    if forensics.bridge_alerts:
        bridge_names = "、".join(
            dict.fromkeys(f"{b.protocol_name} → {b.peer_network}" for b in forensics.bridge_alerts)
        )
        st.warning(
            f"跨鏈橋互動提示：檢出 {len(forensics.bridge_alerts)} 組與官方公開跨鏈橋合約之互動（{bridge_names}）；"
            "可於「異常態樣與動態雷達」分頁檢視明細並執行 EVM 同地址多鏈快篩。"
        )
    raw_mc_cache = st.session_state.get("multichain_scan_cache", {})
    top_mc_hits = (
        raw_mc_cache.get(bundle.target_address.lower())
        if bundle.chain == Chain.ETHEREUM and isinstance(raw_mc_cache, dict)
        else None
    )
    if isinstance(top_mc_hits, list):
        other_chains = [
            h.display_name
            for h in top_mc_hits
            if h.has_activity and h.chain_id != (bundle.evm_chain_id or 1)
        ]
        if other_chains:
            st.info(
                f"同地址跨鏈快篩提示：此 0x 地址另於 {len(other_chains)} 條 EVM 公鏈發現公開交易紀錄"
                f"（{'、'.join(other_chains)}），可於下方一鍵切換目標鏈續追。"
            )
    if active_bench is not None:
        _render_benchmark_walkthrough_banner(active_bench)
    col1, col2, col3, col4 = st.columns(4)
    col1.metric("規則引擎風險分數", f"{result.risk_score or 0} / 100")
    col2.metric("觸發異常態樣數", len(result.findings))
    col3.metric("納入交易筆數", f"{cov.returned} / {cov.requested}")
    col4.metric("資料完整度", "完整" if cov.complete else "部分／截斷")

    diag_severity, diag_headline, diag_bullets = build_behavioral_diagnosis_summary(
        bundle, result.findings, forensics
    )
    diag_text = f"**{diag_headline}**\n" + "\n".join(f"- {b}" for b in diag_bullets)
    if diag_severity == "warning":
        st.warning(diag_text)
    else:
        st.info(diag_text)

    _render_dynamic_behavior_section(result, radar, render_top_alerts=True)

    if not cov.complete:
        st.warning(f"資料涵蓋範圍未完整（complete=False）｜時間區間：{cov.time_range_taipei}")
    else:
        st.caption(f"資料涵蓋時間區間：{cov.time_range_taipei}")
    for note in cov.notes:
        st.caption(f"涵蓋備註：{note}")

    tab_findings, tab_graph, tab_timeline, tab_txs, tab_qa, tab_pdf = st.tabs(
        [
            "異常態樣與動態雷達",
            "資金流向圖譜",
            "時序流速與比例聚類",
            "交易明細與多維過濾",
            "案件統計追問（Q&A）",
            "STR 草稿與數位證據包",
        ]
    )

    with tab_findings:
        st.subheader("規則引擎偵測結果（確定性計算）")
        finding_rows = build_findings_rows(result.findings)
        if finding_rows:
            st.dataframe(pd.DataFrame(finding_rows), use_container_width=True, hide_index=True)
        else:
            st.info("依目前設定之確定性規則，本查詢範圍內未觸發異常態樣。")

        motivation_rows = build_flow_motivation_rows(result.findings, forensics)
        if motivation_rows:
            st.subheader("鏈上金流成因解讀（為什麼資金會這樣移動？）")
            st.caption(
                "將本案檢出之鏈上結構與動態特徵，對照實務常見資金調度動機（如手續費母錢包打氣、防凍結快進快出、拆分規避門檻與混幣切斷追蹤），供專責人員快速掌握脈絡。"
            )
            st.dataframe(pd.DataFrame(motivation_rows), use_container_width=True, hide_index=True)

        _render_dynamic_behavior_section(result, radar, render_top_alerts=False)

        _render_crosschain_bridge_and_scan_section(
            bundle,
            forensics,
            base_cfg=base_cfg,
            etherscan_api_key=etherscan_api_key,
            user_tags=effective_tags,
        )

        _render_watchlist_and_poison_section(
            bundle,
            forensics,
            data_dir=data_dir,
            user_tags=effective_tags,
        )

        st.divider()
        st.subheader("LLM 輔助解釋（經確定性證據核對閘門）")
        llm_view = build_llm_display_sections(result)
        st.caption(llm_view.status_text)

        if llm_view.verified_summary:
            st.success(f"[已核對摘要] {llm_view.verified_summary}")
        elif result.explanation is not None and result.grounding is not None:
            st.warning("案件摘要未通過確定性證據核對，不顯示為已核對敘述（待人工複核）。")

        for vf in llm_view.verified_flags:
            st.success(f"[已核對｜{vf.pattern}] {vf.explanation_zh}")
            st.caption(f"佐證 TxHash：{', '.join(vf.tx_hashes)}")

        for uf in llm_view.unverified_flags:
            st.warning(
                f"[待人工複核] 紅旗 #{uf.index}（{uf.pattern}）— 判定：{uf.verdict}；"
                f"原因：{uf.reasons_text}"
            )

        if llm_view.review_items:
            st.subheader("待確認事項（供專責人員複核）")
            for item in llm_view.review_items:
                st.write(f"- {item}")

        _render_semantic_retrieval_section(
            result=result,
            base_cfg=base_cfg,
            llm_provider=llm_provider,
            llm_api_key=llm_api_key,
        )

    with tab_graph:
        st.subheader("資金流向圖譜")
        legend_text = " ｜ ".join(label for _c, label in build_graph_legend_items(bundle.chain))
        st.caption(f"顏色涵義：{legend_text}")
        history_addrs = [
            addr
            for addr in st.session_state.get("investigated_history", [])
            if isinstance(addr, str) and addr.lower() != bundle.target_address.lower()
        ]
        if history_addrs:
            st.caption(f"原先查詢地址（琥珀金標示）：{' → '.join(history_addrs)}")
        prior_bundles = [
            r.bundle
            for r in st.session_state.get("nav_history", [])
            if isinstance(r, PipelineResult) and r.bundle is not None
        ]
        bridge_txs = collect_historical_bridge_txs(
            bundle,
            prior_bundles,
            previous_addresses=history_addrs,
        )
        if bridge_txs:
            st.info(
                f"提示：目前查詢地址交易較頻繁，與原先查詢地址之 {len(bridge_txs)} 筆互動早於本頁最近擷取時間窗；"
                "已自動從瀏覽歷程補齊該真實鏈上關聯交易（以琥珀金節點與虛線標示，不影響本頁獨立規則分數）。"
            )
        st.caption(
            "預設採「放射狀展開＋合併同向重複邊」避免節點與箭頭重疊；可透過圖譜下方工具列切換排版、展開逐筆邊、篩選疑似重點或點擊「拉開間距 +」。"
            "點擊任一節點或下方「關聯地址清單」任一列，即可開啟詳細資料並選擇「調查此地址」。"
        )
        if bundle.chain == Chain.BITCOIN:
            omitted_legs = sum(
                max(0, len(tx.inputs) - 12) + max(0, len(tx.outputs) - 12)
                for tx in bundle.transactions
                if isinstance(tx, BtcTransaction)
            )
            btc_hint = (
                "比特幣（UTXO）圖譜採交易中繼節點二分圖（utxo_tx_hub），虛線均為「UTXO 關聯邊（推導檢視）」，"
                "保留多輸入／多輸出結構，非一對一直接付款配對。"
            )
            if omitted_legs > 0:
                btc_hint += (
                    f"（偵測到超大型批次交易，圖譜各交易中繼點已精簡省略 {omitted_legs} 筆次要 UTXO 分支，"
                    "優先保留查詢地址、涉入態樣與最大金額；完整明細請見「交易明細」或數位證物包）"
                )
            st.info(btc_hint)
        node_details = build_node_details_map(
            bundle,
            result.findings,
            previous_addresses=history_addrs,
            user_tags=effective_tags,
            bridge_transactions=bridge_txs,
        )
        if result.graph_html_path and Path(result.graph_html_path).is_file():
            raw_graph_html = Path(result.graph_html_path).read_text(encoding="utf-8")
            interactive_html = inject_graph_node_inspector(
                raw_graph_html,
                node_details,
                chain=bundle.chain,
                bridge_transactions=bridge_txs,
            )
            components.html(interactive_html, height=740, scrolling=False)
        else:
            st.warning("資金流向圖譜不可用，其餘檢測結果仍可正常檢視。")

        addr_rows = build_address_summary_rows(node_details)
        if addr_rows:
            st.subheader("關聯地址清單（點擊任一列開啟詳細資料彈窗）")
            selection_event = st.dataframe(
                pd.DataFrame(addr_rows),
                use_container_width=True,
                hide_index=True,
                on_select="rerun",
                selection_mode="single-row",
                key=f"addr_select_{bundle.case_id}",
            )
            selected_rows = (
                list(selection_event.selection.rows)
                if selection_event is not None and hasattr(selection_event, "selection")
                else []
            )
            if selected_rows:
                row_idx = int(selected_rows[0])
                if 0 <= row_idx < len(addr_rows):
                    chosen_addr = str(addr_rows[row_idx]["地址"])
                    chosen_detail = node_details.get(chosen_addr)
                    if chosen_detail is not None:
                        _open_address_detail_dialog(
                            chosen_detail,
                            bundle.chain,
                            data_dir=data_dir,
                            evm_chain_id=bundle.evm_chain_id,
                        )

    with tab_timeline:
        _render_timeline_and_exposure_tab(
            bundle,
            forensics,
            user_tags=effective_tags,
            tracked_asset=intake_meta.tracked_asset,
        )

    with tab_txs:
        _render_filtered_transactions_tab(
            bundle,
            forensics,
            user_tags=effective_tags,
            filters=active_filters,
            tracked_asset=intake_meta.tracked_asset,
            after_utc=after_cutoff,
        )

    with tab_qa:
        _render_case_qa_tab(
            result,
            forensics,
            base_cfg=base_cfg,
            llm_provider=llm_provider,
            llm_api_key=llm_api_key,
            llm_model=llm_model,
        )

    with tab_pdf:
        _render_evidence_pack_tab(result, forensics, user_tags=effective_tags)

    st.divider()
    if bundle.chain == Chain.ETHEREUM:
        st.caption("資料來源標示：Powered by Etherscan")
    st.caption(FIXED_FOOTER_DISCLAIMER)


def _render_sidebar(
    base_cfg: AppConfig,
) -> tuple[str, str, str, str, dict[str, AddressTag]]:
    """Secondary sidebar: API keys, benchmarks, saved cases, and analyst address tags."""
    default_eth_key = (
        base_cfg.data_sources.etherscan_api_key.get_secret_value()
        if base_cfg.data_sources.etherscan_api_key is not None
        else ""
    )
    default_llm_provider = (
        base_cfg.llm.provider if base_cfg.llm.provider in _LLM_PROVIDER_OPTIONS else "none"
    )
    default_llm_key = (
        base_cfg.llm.api_key.get_secret_value() if base_cfg.llm.api_key is not None else ""
    )
    default_llm_model = base_cfg.llm.model or ""

    if not st.session_state.get("_local_env_initialized"):
        if default_eth_key and not st.session_state.get("etherscan_api_key_input"):
            st.session_state["etherscan_api_key_input"] = default_eth_key
        if (
            default_llm_provider != "none"
            and st.session_state.get("llm_provider_select", "none") == "none"
        ):
            st.session_state["llm_provider_select"] = default_llm_provider
        if default_llm_key and not st.session_state.get("llm_api_key_input"):
            st.session_state["llm_api_key_input"] = default_llm_key
        st.session_state["_local_env_initialized"] = True

    with st.sidebar:
        st.header("系統設定與案件工具")
        with st.expander(
            "API 金鑰與 AI 模型設定",
            expanded=not bool(default_eth_key or default_llm_key),
        ):
            if default_eth_key or default_llm_key:
                st.caption(
                    "已自動套用本機 .env 設定（金鑰以密碼遮罩顯示，僅存於本機不入版控；亦可於下方直接修改覆寫）。"
                )
            else:
                st.caption(
                    "金鑰可設於本機 .env 開啟自動套用，或於下方手動輸入（僅保存於本次工作階段，不寫入案件 JSON）。"
                )
            etherscan_api_key = st.text_input(
                "Etherscan API Key（查詢 Ethereum 必填）",
                type="password",
                placeholder="請輸入您自己的 Etherscan V2 API Key",
                key="etherscan_api_key_input",
            )
            llm_provider = st.selectbox(
                "LLM 輔助解釋提供者",
                list(_LLM_PROVIDER_OPTIONS),
                key="llm_provider_select",
            )
            llm_api_key = ""
            llm_model = ""
            if llm_provider != "none":
                if (
                    "llm_api_key_input" not in st.session_state
                    and llm_provider == default_llm_provider
                    and default_llm_key
                ):
                    st.session_state["llm_api_key_input"] = default_llm_key
                llm_api_key = st.text_input(
                    "LLM API Key（啟用 LLM 必填）",
                    type="password",
                    placeholder="請輸入對應之 LLM API Key",
                    key="llm_api_key_input",
                )
                verified_models = _list_verified_models(llm_provider)
                if len(verified_models) > 1:
                    model_widget_key = f"verified_model_select_{llm_provider}"
                    if (
                        model_widget_key not in st.session_state
                        and default_llm_model in verified_models
                    ):
                        st.session_state[model_widget_key] = default_llm_model
                    llm_model = st.selectbox(
                        "已查證模型（來自 config/models.toml）",
                        verified_models,
                        key=model_widget_key,
                    )
                if llm_provider == "iai":
                    st.caption(
                        "高科大 IAI AI Hub 支援對話紅旗解釋與 Embedding／Reranker 語意檢索；"
                        "建議日常查詢使用預設高速模型，複雜案件再切換至大模型。"
                    )
                else:
                    st.caption(
                        "提醒：啟用前須先於 config/models.toml 填入已查證之 model 與 verified_on。"
                    )

        with st.expander("經典標竿驗證案例（免 API Key）", expanded=False):
            st.caption(
                "內建有明確預期答案之標準案例（含典型假投資／殺豬盤水房、30 日養號突變與 Ronin 案發初期精簡版），"
                "可一鍵驗證系統規則與證據核對，並對照逐跳金流成因。"
            )
            bench_by_title = {spec.display_title: spec for spec in BENCHMARK_CASES}
            chosen_bench_title = st.selectbox(
                "選擇標竿教學／驗證案例",
                list(bench_by_title.keys()),
                key="selected_benchmark_title",
            )
            if st.button("載入標竿驗證案例", use_container_width=True, key="load_benchmark_btn"):
                chosen_bench_spec = bench_by_title[chosen_bench_title]
                loaded_bench = load_benchmark_case(chosen_bench_spec.key, base_cfg)
                stored_benches = dict(st.session_state.get("benchmark_by_case_id", {}))
                stored_benches[loaded_bench.spec.case_id] = loaded_bench
                st.session_state["benchmark_by_case_id"] = stored_benches
                _push_navigation_result(loaded_bench.result)

        with st.expander("本機已保存案件（data/cases/）", expanded=False):
            saved_paths = list_saved_cases(base_cfg.data_dir)
            if saved_paths:
                path_by_name = {p.name: p for p in saved_paths}
                selected_name = st.selectbox("選擇本機案件 JSON", list(path_by_name.keys()))
                if st.button("載入本機案件"):
                    loaded = load_case_result(path_by_name[selected_name])
                    _push_navigation_result(loaded)
            else:
                st.caption("尚無已保存之本機案件紀錄。")

        with st.expander("地址標籤管理（人工自訂）", expanded=False):
            st.caption(
                "僅由您手動標記並保存於本機 data/address_tags.json（不自動推斷身分，不影響規則分數與 LLM）。"
            )
            tag_addr = st.text_input(
                "標籤目標地址",
                placeholder="0x... 或 bc1q... / 1... / 3...",
                key="sidebar_tag_addr_input",
            )
            tag_label = st.text_input(
                "標籤名稱（人工自訂）",
                placeholder="例：待查中繼錢包 A",
                key="sidebar_tag_label_input",
            )
            tag_category = st.selectbox(
                "標籤分類（人工自訂）",
                list(TAG_CATEGORIES),
                key="sidebar_tag_category_select",
            )
            tag_note = st.text_input(
                "標籤備註（選填）",
                placeholder="選填複核備註",
                key="sidebar_tag_note_input",
            )
            tc1, tc2 = st.columns(2)
            with tc1:
                if st.button("儲存標籤", use_container_width=True, key="sidebar_save_tag_btn"):
                    try:
                        saved_tag = upsert_address_tag(
                            base_cfg.data_dir,
                            address=tag_addr,
                            label=tag_label,
                            category=tag_category,
                            note=tag_note,
                        )
                        st.success(f"已儲存標籤：{saved_tag.label}")
                    except ValueError as exc:
                        st.error(str(exc))
            with tc2:
                if st.button("刪除標籤", use_container_width=True, key="sidebar_delete_tag_btn"):
                    if delete_address_tag(base_cfg.data_dir, tag_addr):
                        st.success("已移除該地址之本機標籤。")
                    else:
                        st.info("找不到對應地址之本機標籤。")

            user_tags = load_address_tags(base_cfg.data_dir)
            if user_tags:
                st.caption(f"本機已保存 {len(user_tags)} 筆人工自訂標籤：")
                st.dataframe(
                    pd.DataFrame(build_tags_summary_rows(user_tags)),
                    use_container_width=True,
                    hide_index=True,
                )
            else:
                st.caption("尚無本機自訂標籤。")

        st.divider()
        st.caption(f"LLM 模式：{llm_provider}")
        st.caption(FIXED_FOOTER_DISCLAIMER)

    return etherscan_api_key, llm_provider, llm_api_key, llm_model, user_tags


def _render_intake_panel(
    base_cfg: AppConfig,
    *,
    etherscan_api_key: str,
    llm_provider: str,
    llm_api_key: str,
    llm_model: str,
) -> GlobalFilterSettings:
    """Main-area intake form: 4 primary inputs plus one collapsible advanced menu."""
    evm_labels, evm_by_label, evm_label_by_id = _load_evm_chain_options()

    pending_sync_addr = st.session_state.pop("pending_sync_address", None)
    pending_sync_chain = st.session_state.pop("pending_sync_chain", None)
    pending_sync_evm_id = st.session_state.pop("pending_sync_evm_chain_id", None)
    if isinstance(pending_sync_addr, str) and pending_sync_addr.strip():
        st.session_state["target_address_input"] = pending_sync_addr.strip()
    if isinstance(pending_sync_chain, Chain):
        st.session_state["selected_chain_label"] = _CHAIN_LABELS[pending_sync_chain]
    if isinstance(pending_sync_evm_id, int) and pending_sync_evm_id in evm_label_by_id:
        st.session_state["selected_evm_network_label"] = evm_label_by_id[pending_sync_evm_id]

    pending_addr = st.session_state.pop("pending_investigate_address", None)
    pending_chain = st.session_state.pop("pending_investigate_chain", None)
    pending_evm_id = st.session_state.pop("pending_investigate_evm_chain_id", None)
    if isinstance(pending_addr, str) and pending_addr.strip():
        st.session_state["target_address_input"] = pending_addr.strip()
    if isinstance(pending_chain, Chain):
        st.session_state["selected_chain_label"] = _CHAIN_LABELS[pending_chain]
    if isinstance(pending_evm_id, int) and pending_evm_id in evm_label_by_id:
        st.session_state["selected_evm_network_label"] = evm_label_by_id[pending_evm_id]

    with _card():
        st.subheader("案件查詢輸入")
        row1_left, row1_right = st.columns(2)
        with row1_left:
            address = st.text_input(
                "涉案錢包地址",
                placeholder="0x... 或 bc1q... / 1... / 3...",
                key="target_address_input",
            )
        with row1_right:
            start_tx_hash = st.text_input(
                "起始交易雜湊值",
                value="",
                placeholder="選填：起始錨點 TxHash（0x... 或 64 位十六進位）",
                key="start_tx_hash_input",
            )
        row2_left, row2_right = st.columns(2)
        with row2_left:
            tracked_label = st.selectbox(
                "追蹤幣種",
                list(TRACKED_ASSET_OPTIONS.keys()),
                key="tracked_asset_select",
            )
        with row2_right:
            case_note = st.text_input(
                "報案案號／案件備註",
                value="",
                placeholder="選填：報案案號或案件摘要備註（將寫入報告與證據包）",
                key="case_ref_note_input",
            )

        with st.expander("深入追蹤與過濾門檻", expanded=False):
            adv_left, adv_right = st.columns(2)
            with adv_left:
                st.write("**深入追蹤範圍**")
                chain_label = st.selectbox(
                    "區塊鏈別（EVM 多鏈 ／ Bitcoin）",
                    list(_CHAIN_OPTIONS.keys()),
                    key="selected_chain_label",
                )
                selected_evm_chain_id = base_cfg.data_sources.etherscan_chain_id
                if chain_label == "Ethereum":
                    if (
                        "selected_evm_network_label" not in st.session_state
                        and base_cfg.data_sources.etherscan_chain_id in evm_label_by_id
                    ):
                        st.session_state["selected_evm_network_label"] = evm_label_by_id[
                            base_cfg.data_sources.etherscan_chain_id
                        ]
                    evm_net_label = st.selectbox(
                        "EVM 網路（Etherscan V2 多鏈）",
                        evm_labels,
                        key="selected_evm_network_label",
                    )
                    chosen_spec = evm_by_label.get(evm_net_label, resolve_evm_chain_spec(1))
                    selected_evm_chain_id = chosen_spec.chain_id
                    if not chosen_spec.free_tier:
                        st.caption(
                            "提醒：此 EVM 網路於 Etherscan V2 需付費方案 API Key；"
                            "免費層金鑰可直接查詢 Ethereum、Polygon、Arbitrum、Linea、Scroll、Mantle。"
                        )
                sort_label = st.selectbox(
                    "交易時間窗方向",
                    list(_SORT_ORDER_OPTIONS.keys()),
                    key="selected_sort_order_label",
                )
                selected_sort_order = _SORT_ORDER_OPTIONS.get(sort_label, "desc")
                fetch_all = st.checkbox(
                    "允許自動分頁抓取全部歷史交易（追求資料完整度「完整」）",
                    value=False,
                    key="fetch_all_transactions_checkbox",
                )
                if fetch_all:
                    limit = 5000
                    st.caption(
                        "已啟用完整歷史擷取：將自動逐頁抓取全部公開紀錄（單次安全護欄上限 5,000 筆）。"
                    )
                else:
                    limit = st.slider("單次擷取交易筆數上限", min_value=20, max_value=50, value=50)
                upstream_hops = st.slider(
                    "上游污點追溯層數（Hop）",
                    min_value=1,
                    max_value=3,
                    value=2,
                )
                scan_multichain = False
                if chain_label == "Ethereum":
                    scan_multichain = st.checkbox(
                        "同步快篩同地址於 6 條免費層 EVM 公鏈之活動",
                        value=False,
                        key="scan_multichain_evm_checkbox",
                    )
            with adv_right:
                st.write("**過濾門檻與雜訊排除**")
                st.caption("零元交易（0 金額轉帳與 0 sat 空腳本）已預設自動去除。")
                global_min_amount_raw = st.text_input(
                    "最低金額過濾門檻",
                    value="0",
                    key="global_min_amount_input",
                )
                global_hide_noise = st.checkbox(
                    "一併濾除極小額粉塵與疑似投毒雜訊",
                    value=False,
                    key="global_hide_noise_checkbox",
                )
                global_after_anchor = st.checkbox(
                    "僅顯示起始交易時間點（含）之後續金流",
                    value=False,
                    key="global_after_anchor_checkbox",
                )

        is_jump = isinstance(pending_addr, str) and bool(pending_addr.strip())
        should_run = (
            st.button("執行鏈上金流分析", type="primary", use_container_width=True) or is_jump
        )
        if should_run:
            selected_chain = (
                pending_chain if isinstance(pending_chain, Chain) else _CHAIN_OPTIONS[chain_label]
            )
            effective_evm_id = (
                pending_evm_id if isinstance(pending_evm_id, int) else selected_evm_chain_id
            )
            target_addr = (
                pending_addr.strip()
                if isinstance(pending_addr, str) and pending_addr.strip()
                else address
            )
            _execute_investigation(
                base_cfg=base_cfg,
                selected_chain=selected_chain,
                address=target_addr,
                limit=limit,
                upstream_hops=upstream_hops,
                evm_chain_id=effective_evm_id,
                sort_order=selected_sort_order,
                etherscan_api_key=etherscan_api_key,
                llm_provider=llm_provider,
                llm_api_key=llm_api_key,
                llm_model=llm_model,
                start_tx_hash=start_tx_hash,
                case_note=case_note,
                tracked_asset=TRACKED_ASSET_OPTIONS.get(tracked_label, "ALL"),
                min_amount_raw=global_min_amount_raw,
                fetch_all=bool(fetch_all),
                scan_multichain=bool(scan_multichain),
                is_jump=is_jump,
            )

    return GlobalFilterSettings(
        min_amount_raw=global_min_amount_raw,
        hide_noise=bool(global_hide_noise),
        after_anchor=bool(global_after_anchor),
    )


def main() -> None:
    """Streamlit application entrypoint."""
    st.set_page_config(page_title="TraceCopilot 鏈上可疑金流輔助複核系統", layout="wide")
    st.title("TraceCopilot 鏈上可疑金流輔助複核系統")
    st.caption("規則偵測 × 證據核對（Grounding）× 資金圖譜 × STR 初審草稿（輔助專責人員複核）")

    try:
        base_cfg = load_base_config()
    except ConfigError as exc:
        st.error(f"系統設定錯誤，請檢查 config/*.toml：{exc}")
        st.caption(FIXED_FOOTER_DISCLAIMER)
        return

    etherscan_api_key, llm_provider, llm_api_key, llm_model, user_tags = _render_sidebar(base_cfg)
    filters = _render_intake_panel(
        base_cfg,
        etherscan_api_key=etherscan_api_key,
        llm_provider=llm_provider,
        llm_api_key=llm_api_key,
        llm_model=llm_model,
    )

    current_result = st.session_state.get("pipeline_result")
    if isinstance(current_result, PipelineResult):
        _render_result(
            current_result,
            base_cfg=base_cfg,
            etherscan_api_key=etherscan_api_key,
            llm_provider=llm_provider,
            llm_api_key=llm_api_key,
            llm_model=llm_model,
            user_tags=user_tags,
            filters=filters,
        )
    else:
        st.info(
            "請於上方輸入「涉案錢包地址」並按下「執行鏈上金流分析」；"
            "亦可展開左側「經典標竿驗證案例」一鍵載入有明確答案之示範案件（免 API Key）。"
        )
        st.caption(FIXED_FOOTER_DISCLAIMER)


if __name__ == "__main__":
    main()
