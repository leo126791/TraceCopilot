"""Streamlit presentation layer for TraceCopilot.

Presentation-only entrypoint (``make run``):
- Contains zero business logic and never makes direct HTTP or LLM SDK calls.
- Never injects raw HTML via markdown; embeds PyVis via ``streamlit.components.v1.html``.
- Renders solely from ``PipelineResult`` with strict grounding gating.
"""

from __future__ import annotations

import time
from pathlib import Path

import pandas as pd
import streamlit as st
import streamlit.components.v1 as components

from tracecopilot.config import AppConfig, ConfigError, load_config, load_models_catalog
from tracecopilot.domain import Chain, PipelineResult
from tracecopilot.pipeline import (
    TAG_CATEGORIES,
    AddressTag,
    RetrievalSummary,
    delete_address_tag,
    list_saved_cases,
    load_address_tags,
    load_case_result,
    retrieve_case_references,
    run_investigation,
    upsert_address_tag,
)
from tracecopilot.report import FIXED_FOOTER_DISCLAIMER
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


def _open_address_detail_dialog(
    detail: NodeDetailView,
    chain: Chain,
    *,
    data_dir: Path | None = None,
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
    etherscan_api_key: str,
    llm_provider: str,
    llm_api_key: str,
    llm_model: str = "",
) -> None:
    if not address.strip():
        st.error("請輸入有效的以太坊或比特幣地址。")
        return
    if selected_chain == Chain.ETHEREUM and not etherscan_api_key.strip():
        st.error("查詢 Ethereum 須先於上方輸入您自己的 Etherscan API Key。")
        return
    try:
        runtime_cfg = load_config(
            env=build_ui_env(
                base_cfg=base_cfg,
                etherscan_api_key=etherscan_api_key,
                llm_provider=llm_provider,
                llm_api_key=llm_api_key,
                llm_model=llm_model,
            )
        )
    except ConfigError as exc:
        st.error(f"API 或模型設定驗證失敗：{exc}")
        return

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
            )
    _push_navigation_result(new_result)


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


def _render_result(
    result: PipelineResult,
    *,
    base_cfg: AppConfig | None = None,
    llm_provider: str = "none",
    llm_api_key: str = "",
    user_tags: dict[str, AddressTag] | None = None,
) -> None:
    _render_navigation_bar(user_tags=user_tags)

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

    cov = format_coverage_summary(bundle)
    col1, col2, col3, col4 = st.columns(4)
    col1.metric("規則引擎風險分數", f"{result.risk_score or 0} / 100")
    col2.metric("觸發異常態樣數", len(result.findings))
    col3.metric("納入交易筆數", f"{cov.returned} / {cov.requested}")
    col4.metric("資料完整度", "完整" if cov.complete else "部分／截斷")

    if not cov.complete:
        st.warning(f"資料涵蓋範圍未完整（complete=False）｜時間區間：{cov.time_range_taipei}")
    else:
        st.caption(f"資料涵蓋時間區間：{cov.time_range_taipei}")
    for note in cov.notes:
        st.caption(f"涵蓋備註：{note}")

    tab_findings, tab_graph, tab_txs, tab_pdf = st.tabs(
        ["異常態樣與輔助說明", "資金流向圖譜", "交易佐證明細", "STR 初審草稿 PDF"]
    )

    with tab_findings:
        st.subheader("規則引擎偵測結果（確定性計算）")
        finding_rows = build_findings_rows(result.findings)
        if finding_rows:
            st.dataframe(pd.DataFrame(finding_rows), use_container_width=True, hide_index=True)
        else:
            st.info("依目前設定之確定性規則，本查詢範圍內未觸發異常態樣。")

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
            st.info(
                "比特幣（UTXO）圖譜採交易中繼節點二分圖（utxo_tx_hub），虛線均為「UTXO 關聯邊（推導檢視）」，"
                "保留多輸入／多輸出結構，非一對一直接付款配對。"
            )
        node_details = build_node_details_map(
            bundle,
            result.findings,
            previous_addresses=history_addrs,
            user_tags=user_tags,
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
                            data_dir=base_cfg.data_dir if base_cfg is not None else None,
                        )

    with tab_txs:
        st.subheader("正規化交易佐證明細（UTC+8）")
        tx_rows = build_transactions_rows(bundle, user_tags=user_tags)
        if tx_rows:
            st.dataframe(pd.DataFrame(tx_rows), use_container_width=True, hide_index=True)
        else:
            st.info("本查詢範圍內無交易紀錄。")

    with tab_pdf:
        st.subheader("STR 初審草稿 PDF（供人工複核下載）")
        st.caption("本系統不自動核定、不自動送件，僅產出欄位對照之初審草稿供專責人員複核。")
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

    st.divider()
    if bundle.chain == Chain.ETHEREUM:
        st.caption("資料來源標示：Powered by Etherscan")
    st.caption(FIXED_FOOTER_DISCLAIMER)


def _render_sidebar(base_cfg: AppConfig) -> tuple[str, str, dict[str, AddressTag]]:
    pending_sync_addr = st.session_state.pop("pending_sync_address", None)
    pending_sync_chain = st.session_state.pop("pending_sync_chain", None)
    if isinstance(pending_sync_addr, str) and pending_sync_addr.strip():
        st.session_state["target_address_input"] = pending_sync_addr.strip()
    if isinstance(pending_sync_chain, Chain):
        st.session_state["selected_chain_label"] = _CHAIN_LABELS[pending_sync_chain]

    pending_addr = st.session_state.pop("pending_investigate_address", None)
    pending_chain = st.session_state.pop("pending_investigate_chain", None)
    if isinstance(pending_addr, str) and pending_addr.strip():
        st.session_state["target_address_input"] = pending_addr.strip()
    if isinstance(pending_chain, Chain):
        st.session_state["selected_chain_label"] = _CHAIN_LABELS[pending_chain]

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
        st.header("API 金鑰設定")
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

        st.divider()
        st.header("查詢參數")
        chain_label = st.selectbox(
            "區塊鏈別（MVP）",
            list(_CHAIN_OPTIONS.keys()),
            key="selected_chain_label",
        )
        address = st.text_input(
            "目標鏈上地址",
            placeholder="0x... 或 bc1q... / 1... / 3...",
            key="target_address_input",
        )
        limit = st.slider("擷取最近交易筆數上限", min_value=20, max_value=50, value=50)

        should_run = st.button("執行鏈上金流分析", type="primary") or (
            isinstance(pending_addr, str) and bool(pending_addr.strip())
        )
        if should_run:
            selected_chain = (
                pending_chain if isinstance(pending_chain, Chain) else _CHAIN_OPTIONS[chain_label]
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
                etherscan_api_key=etherscan_api_key,
                llm_provider=llm_provider,
                llm_api_key=llm_api_key,
                llm_model=llm_model,
            )

        st.divider()
        st.subheader("本機已保存案件（data/cases/）")
        saved_paths = list_saved_cases(base_cfg.data_dir)
        if saved_paths:
            path_by_name = {p.name: p for p in saved_paths}
            selected_name = st.selectbox("選擇本機案件 JSON", list(path_by_name.keys()))
            if st.button("載入本機案件"):
                loaded = load_case_result(path_by_name[selected_name])
                _push_navigation_result(loaded)
        else:
            st.caption("尚無已保存之本機案件紀錄。")

        st.divider()
        st.subheader("地址標籤管理（人工自訂）")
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

    return llm_provider, llm_api_key, user_tags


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

    llm_provider, llm_api_key, user_tags = _render_sidebar(base_cfg)

    current_result = st.session_state.get("pipeline_result")
    if isinstance(current_result, PipelineResult):
        _render_result(
            current_result,
            base_cfg=base_cfg,
            llm_provider=llm_provider,
            llm_api_key=llm_api_key,
            user_tags=user_tags,
        )
    else:
        st.info("請於左側自行輸入所需 API Key 與目標地址執行分析，或載入本機已保存案件。")
        st.caption(FIXED_FOOTER_DISCLAIMER)


if __name__ == "__main__":
    main()
