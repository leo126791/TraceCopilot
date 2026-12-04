"""Pure presentation view-models for the Streamlit UI (strictly no business logic)."""

from __future__ import annotations

import json
import re
import unicodedata
from collections.abc import Collection, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime
from decimal import Decimal
from zoneinfo import ZoneInfo

from tracecopilot.config import AppConfig
from tracecopilot.domain import (
    BtcTransaction,
    CaseBundle,
    Chain,
    EvmTransfer,
    Finding,
    PipelineResult,
)
from tracecopilot.pipeline import AddressTag, RetrievedMatch, normalize_tag_key

_TAIPEI_TZ = ZoneInfo("Asia/Taipei")
_SAFE_SYMBOL_RE = re.compile(r"[A-Za-z0-9 ._\-]{1,32}")
_INVALID_ASSET_PLACEHOLDER = "<invalid-token-name>"
_NON_INVESTIGABLE_NODES: frozenset[str] = frozenset(
    {"<contract-creation>", "<non-standard-script>"}
)

COLOR_CURRENT_TARGET = "#1d4ed8"
COLOR_PREVIOUS_TARGET = "#f59e0b"
COLOR_FLAGGED_NODE = "#dc2626"
COLOR_COUNTERPARTY_NODE = "#64748b"
COLOR_BTC_HUB_NODE = "#0f766e"
COLOR_SPECIAL_NODE = "#7c3aed"


@dataclass(frozen=True)
class NodeDetailView:
    """Deterministic per-node detail summary for popup dialogs and graph inspector."""

    node_id: str
    investigable: bool
    role: str
    color: str
    is_previous_target: bool
    is_flagged: bool
    inbound_count: int
    outbound_count: int
    tx_count: int
    inbound_totals: tuple[str, ...]
    outbound_totals: tuple[str, ...]
    patterns: tuple[str, ...]
    first_seen_taipei: str
    last_seen_taipei: str
    related_txs: tuple[dict[str, str], ...]
    user_tag: str = ""
    user_tag_category: str = ""
    user_tag_note: str = ""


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


def _lookup_tag(
    address: str | None,
    user_tags: Mapping[str, AddressTag] | None,
) -> AddressTag | None:
    if not address or not user_tags:
        return None
    key = normalize_tag_key(address)
    return user_tags.get(key)


def _format_addr_with_tag(
    address: str | None,
    fallback: str,
    user_tags: Mapping[str, AddressTag] | None,
) -> str:
    if not address:
        return fallback
    tag = _lookup_tag(address, user_tags)
    if tag is None:
        return address
    return f"[{tag.label}] {address}"


def build_transactions_rows(
    bundle: CaseBundle,
    *,
    user_tags: Mapping[str, AddressTag] | None = None,
) -> list[dict[str, str]]:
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
                    "來源（From / Inputs）": _format_addr_with_tag(tx.from_addr, "-", user_tags),
                    "去向（To / Outputs）": _format_addr_with_tag(
                        tx.to_addr, "<contract-creation>", user_tags
                    ),
                    "金額": f"{tx.amount} {safe_symbol}",
                    "資料來源": tx.provenance.source_api,
                }
            )
        elif isinstance(tx, BtcTransaction):
            pos_in = [leg for leg in tx.inputs if leg.value_sat > 0] or list(tx.inputs)
            pos_out = [leg for leg in tx.outputs if leg.value_sat > 0] or list(tx.outputs)
            shown_in = pos_in[:10]
            shown_out = pos_out[:10]
            in_str = "; ".join(
                f"{_format_addr_with_tag(leg.address, '<non-standard-script>', user_tags)} ({leg.value_sat} sat)"
                for leg in shown_in
            )
            if len(pos_in) > len(shown_in):
                in_str += f"; ...（另有 {len(pos_in) - len(shown_in)} 筆輸入）"
            out_str = "; ".join(
                f"{_format_addr_with_tag(leg.address, '<non-standard-script>', user_tags)} ({leg.value_sat} sat)"
                for leg in shown_out
            )
            if len(pos_out) > len(shown_out):
                out_str += f"; ...（另有 {len(pos_out) - len(shown_out)} 筆輸出）"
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


def build_retrieval_rows(matches: Sequence[RetrievedMatch]) -> list[dict[str, str]]:
    """Format Embedding + Reranker semantic matches into neutral display rows."""
    rows: list[dict[str, str]] = []
    for m in matches:
        rerank_disp = f"{m.rerank_score:.4f}" if m.rerank_score is not None else "（未使用重排）"
        row: dict[str, str] = {
            "項目": m.doc.title,
            "來源": m.doc.source,
            "重排分數（Rerank）": rerank_disp,
            "向量相似度（Cosine）": f"{m.embedding_score:.4f}",
            "狀態": "暫定參考（PROVISIONAL）" if m.doc.provisional else "本機歷史紀錄",
            "參考摘要": m.doc.summary,
        }
        rows.append(row)
    return rows


def format_chain_display(bundle: CaseBundle) -> str:
    """Format chain and optional EVM sub-network (``chainid``) for UI presentation."""
    if bundle.chain == Chain.BITCOIN:
        return "Bitcoin（比特幣主網）"
    cid = bundle.evm_chain_id or 1
    if cid == 1:
        return "Ethereum Mainnet（以太坊主網｜chainid=1）"
    net = re.sub(r"[\x00-\x1f\x7f]+", " ", bundle.evm_network or "").strip() or f"EVM Chain {cid}"
    return f"{net}（chainid={cid}）"


def format_nav_breadcrumb(
    results: Sequence[PipelineResult],
    current_index: int,
    *,
    user_tags: Mapping[str, AddressTag] | None = None,
) -> str:
    """Format a compact navigation breadcrumb trail for Back/Forward history."""
    total = len(results)
    if total == 0:
        return ""
    clamped = max(0, min(current_index, total - 1))
    labels: list[str] = []
    for idx, res in enumerate(results):
        if res.bundle is not None:
            addr = res.bundle.target_address
            short = f"{addr[:8]}...{addr[-6:]}" if len(addr) > 16 else addr
            tag = _lookup_tag(addr, user_tags)
            base_disp = f"{tag.label} ({short})" if tag is not None else short
            cid = res.bundle.evm_chain_id or 1
            display = (
                f"[chain:{cid}] {base_disp}"
                if res.bundle.chain == Chain.ETHEREUM and cid != 1
                else base_disp
            )
        else:
            display = "查詢失敗"
        labels.append(f"【{display}】" if idx == clamped else display)
    # Keep recent window around current_index if history grows very long
    if len(labels) > 6:
        start = max(0, min(clamped - 2, len(labels) - 6))
        visible = labels[start : start + 6]
        prefix = "... → " if start > 0 else ""
        suffix = " → ..." if start + 6 < len(labels) else ""
        trail = f"{prefix}{' → '.join(visible)}{suffix}"
    else:
        trail = " → ".join(labels)
    return f"瀏覽歷程（第 {clamped + 1} / {total} 頁）：{trail}"


def build_tags_summary_rows(user_tags: Mapping[str, AddressTag]) -> list[dict[str, str]]:
    """Format local analyst-authored address tags into flat display rows."""
    rows: list[dict[str, str]] = []
    for key in sorted(user_tags.keys()):
        tag = user_tags[key]
        rows.append(
            {
                "標籤名稱": tag.label,
                "分類": tag.category,
                "地址": tag.address,
                "備註": tag.note or "-",
                "更新時間（UTC+8）": format_time_taipei(tag.updated_at),
            }
        )
    return rows


def build_ui_env(
    *,
    base_cfg: AppConfig,
    etherscan_api_key: str,
    llm_provider: str,
    llm_api_key: str,
    llm_model: str = "",
    evm_chain_id: int | None = None,
) -> dict[str, str]:
    """Build an explicit runtime env mapping from active UI session settings."""
    effective_chain_id = (
        evm_chain_id if evm_chain_id is not None else base_cfg.data_sources.etherscan_chain_id
    )
    env_map = {
        "ETHERSCAN_API_KEY": etherscan_api_key.strip(),
        "ETHERSCAN_BASE_URL": base_cfg.data_sources.etherscan_base_url,
        "ETHERSCAN_CHAIN_ID": str(effective_chain_id),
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
    if llm_model.strip():
        env_map["LLM_MODEL"] = llm_model.strip()
    return env_map


def _format_decimal_clean(value: Decimal) -> str:
    if value == 0:
        return "0"
    rendered = format(value.normalize(), "f")
    if "." in rendered:
        rendered = rendered.rstrip("0").rstrip(".")
    return rendered


class _NodeAccumulator:
    def __init__(
        self,
        node_id: str,
        *,
        role: str,
        color: str,
        investigable: bool,
        is_previous_target: bool = False,
        is_flagged: bool = False,
        user_tag: str = "",
        user_tag_category: str = "",
        user_tag_note: str = "",
    ) -> None:
        self.node_id = node_id
        self.role = role
        self.color = color
        self.investigable = investigable
        self.is_previous_target = is_previous_target
        self.is_flagged = is_flagged
        self.user_tag = user_tag
        self.user_tag_category = user_tag_category
        self.user_tag_note = user_tag_note
        self.inbound_count = 0
        self.outbound_count = 0
        self.tx_hashes: set[str] = set()
        self.in_totals: dict[str, Decimal] = {}
        self.out_totals: dict[str, Decimal] = {}
        self.patterns: list[str] = []
        self.times: list[datetime] = []
        self.related_txs: list[dict[str, str]] = []

    def add_pattern(self, pattern: str) -> None:
        if pattern not in self.patterns:
            self.patterns.append(pattern)

    def record(
        self,
        *,
        tx_hash: str,
        block_time: datetime | None,
        direction: str,
        counterparty: str,
        asset_label: str,
        amount: Decimal,
        amount_display: str,
    ) -> None:
        self.tx_hashes.add(tx_hash)
        if block_time is not None:
            self.times.append(block_time)
        if direction == "轉入":
            self.inbound_count += 1
            self.in_totals[asset_label] = self.in_totals.get(asset_label, Decimal(0)) + amount
        elif direction == "轉出":
            self.outbound_count += 1
            self.out_totals[asset_label] = self.out_totals.get(asset_label, Decimal(0)) + amount
        self.related_txs.append(
            {
                "TxHash": tx_hash,
                "時間（UTC+8）": format_time_taipei(block_time),
                "方向": direction,
                "對手方": counterparty,
                "金額": amount_display,
            }
        )

    def freeze(self) -> NodeDetailView:
        in_totals = tuple(
            f"{_format_decimal_clean(val)} {asset}" for asset, val in sorted(self.in_totals.items())
        )
        out_totals = tuple(
            f"{_format_decimal_clean(val)} {asset}"
            for asset, val in sorted(self.out_totals.items())
        )
        first_seen = format_time_taipei(min(self.times)) if self.times else "無"
        last_seen = format_time_taipei(max(self.times)) if self.times else "無"
        return NodeDetailView(
            node_id=self.node_id,
            investigable=self.investigable,
            role=self.role,
            color=self.color,
            is_previous_target=self.is_previous_target,
            is_flagged=self.is_flagged,
            inbound_count=self.inbound_count,
            outbound_count=self.outbound_count,
            tx_count=len(self.tx_hashes),
            inbound_totals=in_totals,
            outbound_totals=out_totals,
            patterns=tuple(self.patterns),
            first_seen_taipei=first_seen,
            last_seen_taipei=last_seen,
            related_txs=tuple(self.related_txs),
            user_tag=self.user_tag,
            user_tag_category=self.user_tag_category,
            user_tag_note=self.user_tag_note,
        )


def _node_key(address: str) -> str:
    return address.lower() if address.startswith(("0x", "0X")) else address


def _shorten_node_label(addr: str) -> str:
    if len(addr) <= 16:
        return addr
    return f"{addr[:8]}...{addr[-6:]}"


def collect_historical_bridge_txs(
    bundle: CaseBundle,
    prior_bundles: Sequence[CaseBundle],
    *,
    previous_addresses: Collection[str] = (),
) -> list[EvmTransfer | BtcTransaction]:
    """Collect verified transactions from prior session bundles linking previous targets to ``bundle``'s target.

    When hopping from a normal wallet A into a high-frequency hub B whose newest 50 transactions no longer
    reach back to the A <-> B transfer, this preserves visual continuity using A's already-verified bundle
    without mutating B's ``CaseBundle``, rule findings, or risk score.
    """
    target_key = _node_key(bundle.target_address)
    target_lower = bundle.target_address.lower()
    allowed_prev_lower = {addr.strip().lower() for addr in previous_addresses if addr.strip()} - {
        target_lower
    }
    if not allowed_prev_lower:
        return []

    seen_evm: set[tuple[str, int | None]] = set()
    seen_btc: set[str] = set()
    for tx in bundle.transactions:
        if isinstance(tx, EvmTransfer):
            seen_evm.add((tx.tx_hash.lower(), tx.log_index))
        elif isinstance(tx, BtcTransaction):
            seen_btc.add(tx.tx_hash.lower())

    bridged: list[EvmTransfer | BtcTransaction] = []
    for prior in prior_bundles:
        if prior.chain != bundle.chain:
            continue
        if bundle.chain == Chain.ETHEREUM and (prior.evm_chain_id or 1) != (
            bundle.evm_chain_id or 1
        ):
            continue
        prior_lower = prior.target_address.lower()
        if prior_lower not in allowed_prev_lower or prior_lower == target_lower:
            continue
        prior_key = _node_key(prior.target_address)
        for tx in prior.transactions:
            if isinstance(tx, EvmTransfer):
                dedup_key = (tx.tx_hash.lower(), tx.log_index)
                if dedup_key in seen_evm:
                    continue
                endpoints = {tx.from_addr.lower(), (tx.to_addr or "").lower()}
                if target_lower in endpoints and prior_lower in endpoints:
                    seen_evm.add(dedup_key)
                    bridged.append(tx)
            elif isinstance(tx, BtcTransaction):
                tx_key = tx.tx_hash.lower()
                if tx_key in seen_btc:
                    continue
                leg_keys = {
                    _node_key(leg.address)
                    for leg in (*tx.inputs, *tx.outputs)
                    if leg.address is not None
                }
                if target_key in leg_keys and prior_key in leg_keys:
                    seen_btc.add(tx_key)
                    bridged.append(tx)
    return bridged


def build_graph_legend_items(chain: Chain) -> tuple[tuple[str, str], ...]:
    """Return neutral color legend entries for the transaction graph."""
    items: list[tuple[str, str]] = [
        (COLOR_CURRENT_TARGET, "藍色：目前查詢地址"),
        (COLOR_PREVIOUS_TARGET, "琥珀金：原先查詢地址／跨頁歷史關聯邊（涉入態樣加紅框）"),
        (COLOR_FLAGGED_NODE, "紅色：涉入疑似態樣之地址／交易邊"),
        (COLOR_COUNTERPARTY_NODE, "灰藍色：一般關聯地址／一般交易邊"),
    ]
    if chain == Chain.BITCOIN:
        items.append(
            (COLOR_BTC_HUB_NODE, "青綠方塊／虛線：BTC 交易中繼節點與 UTXO 關聯邊（推導檢視）")
        )
    return tuple(items)


def build_node_details_map(
    bundle: CaseBundle,
    findings: list[Finding],
    *,
    previous_addresses: Collection[str] = (),
    user_tags: Mapping[str, AddressTag] | None = None,
    bridge_transactions: Sequence[EvmTransfer | BtcTransaction] = (),
) -> dict[str, NodeDetailView]:
    """Compute deterministic per-node detail summaries from ``bundle`` and ``findings``."""
    target_lower = bundle.target_address.lower()
    prev_lower = {addr.strip().lower() for addr in previous_addresses if addr.strip()} - {
        target_lower
    }
    flagged_addrs = {addr.lower() for f in findings for addr in f.addresses}
    addr_patterns: dict[str, list[str]] = {}
    tx_patterns: dict[str, list[str]] = {}
    for finding in findings:
        for addr in finding.addresses:
            pats = addr_patterns.setdefault(addr.lower(), [])
            if finding.pattern not in pats:
                pats.append(finding.pattern)
        for tx_hash in finding.tx_hashes:
            pats = tx_patterns.setdefault(tx_hash.lower(), [])
            if finding.pattern not in pats:
                pats.append(finding.pattern)

    acc: dict[str, _NodeAccumulator] = {}

    def _get_addr(address: str) -> _NodeAccumulator:
        key = _node_key(address)
        if key in acc:
            return acc[key]
        low = address.lower()
        is_flagged = low in flagged_addrs
        is_prev = low in prev_lower
        if low == target_lower:
            role = "目前查詢地址"
            color = COLOR_CURRENT_TARGET
        elif is_prev and is_flagged:
            role = "原先查詢地址（涉入疑似態樣）"
            color = COLOR_PREVIOUS_TARGET
        elif is_prev:
            role = "原先查詢地址"
            color = COLOR_PREVIOUS_TARGET
        elif is_flagged:
            role = "涉入疑似態樣地址"
            color = COLOR_FLAGGED_NODE
        else:
            role = "關聯地址"
            color = COLOR_COUNTERPARTY_NODE
        tag = _lookup_tag(key, user_tags)
        node = _NodeAccumulator(
            key,
            role=role,
            color=color,
            investigable=key not in _NON_INVESTIGABLE_NODES,
            is_previous_target=is_prev,
            is_flagged=is_flagged,
            user_tag=tag.label if tag is not None else "",
            user_tag_category=tag.category if tag is not None else "",
            user_tag_note=tag.note if tag is not None else "",
        )
        for pat in addr_patterns.get(low, ()):
            node.add_pattern(pat)
        acc[key] = node
        return node

    def _get_special(node_id: str, role: str, color: str = COLOR_SPECIAL_NODE) -> _NodeAccumulator:
        if node_id not in acc:
            acc[node_id] = _NodeAccumulator(node_id, role=role, color=color, investigable=False)
        return acc[node_id]

    _get_addr(bundle.target_address)

    def _ingest_tx_list(
        tx_list: Sequence[EvmTransfer | BtcTransaction],
        *,
        is_bridge: bool,
    ) -> None:
        in_dir = "轉入"
        out_dir = "轉出"
        suffix = "（跨頁歷史）" if is_bridge else ""
        for tx in tx_list:
            if isinstance(tx, EvmTransfer):
                safe_symbol = _sanitize_symbol(tx.asset_symbol)
                amt_disp = f"{_format_decimal_clean(tx.amount)} {safe_symbol}{suffix}"
                src_node = _get_addr(tx.from_addr)
                dst_label = (
                    _node_key(tx.to_addr) if tx.to_addr is not None else "<contract-creation>"
                )
                dst_node = (
                    _get_addr(tx.to_addr)
                    if tx.to_addr is not None
                    else _get_special("<contract-creation>", "合約建立目標")
                )
                src_node.record(
                    tx_hash=tx.tx_hash,
                    block_time=tx.block_time,
                    direction=out_dir,
                    counterparty=dst_label,
                    asset_label=safe_symbol,
                    amount=tx.amount,
                    amount_display=amt_disp,
                )
                dst_node.record(
                    tx_hash=tx.tx_hash,
                    block_time=tx.block_time,
                    direction=in_dir,
                    counterparty=src_node.node_id,
                    asset_label=safe_symbol,
                    amount=tx.amount,
                    amount_display=amt_disp,
                )
            elif isinstance(tx, BtcTransaction):
                hub_id = f"tx:{tx.tx_hash}"
                hub_pats = tx_patterns.get(tx.tx_hash.lower(), ())
                hub = _get_special(
                    hub_id,
                    "BTC 交易節點",
                    color="#ea580c" if hub_pats else COLOR_BTC_HUB_NODE,
                )
                for pat in hub_pats:
                    hub.add_pattern(pat)
                for leg in tx.inputs:
                    node = (
                        _get_addr(leg.address)
                        if leg.address is not None
                        else _get_special("<non-standard-script>", "非標準腳本")
                    )
                    sat_dec = Decimal(leg.value_sat)
                    node.record(
                        tx_hash=tx.tx_hash,
                        block_time=tx.block_time,
                        direction=out_dir,
                        counterparty=hub_id,
                        asset_label="sat",
                        amount=sat_dec,
                        amount_display=f"{leg.value_sat} sat{suffix}",
                    )
                    hub.record(
                        tx_hash=tx.tx_hash,
                        block_time=tx.block_time,
                        direction=in_dir,
                        counterparty=node.node_id,
                        asset_label="sat",
                        amount=sat_dec,
                        amount_display=f"{leg.value_sat} sat{suffix}",
                    )
                for leg in tx.outputs:
                    node = (
                        _get_addr(leg.address)
                        if leg.address is not None
                        else _get_special("<non-standard-script>", "非標準腳本")
                    )
                    sat_dec = Decimal(leg.value_sat)
                    node.record(
                        tx_hash=tx.tx_hash,
                        block_time=tx.block_time,
                        direction=in_dir,
                        counterparty=hub_id,
                        asset_label="sat",
                        amount=sat_dec,
                        amount_display=f"{leg.value_sat} sat{suffix}",
                    )
                    hub.record(
                        tx_hash=tx.tx_hash,
                        block_time=tx.block_time,
                        direction=out_dir,
                        counterparty=node.node_id,
                        asset_label="sat",
                        amount=sat_dec,
                        amount_display=f"{leg.value_sat} sat{suffix}",
                    )

    _ingest_tx_list(bundle.transactions, is_bridge=False)
    in_window_keys = set(acc.keys())
    if bridge_transactions:
        _ingest_tx_list(bridge_transactions, is_bridge=True)
        for key, node_acc in acc.items():
            if key not in in_window_keys and node_acc.is_previous_target:
                node_acc.role = "原先查詢地址（跨頁歷史關聯）"

    return {k: v.freeze() for k, v in acc.items()}


def build_address_summary_rows(
    details_map: dict[str, NodeDetailView],
) -> list[dict[str, str | int]]:
    """Build sorted summary rows for investigable addresses (current & previous targets first)."""
    role_rank = {
        "目前查詢地址": 0,
        "原先查詢地址（涉入疑似態樣）": 1,
        "原先查詢地址": 2,
        "原先查詢地址（跨頁歷史關聯）": 2,
        "涉入疑似態樣地址": 3,
        "關聯地址": 4,
    }
    investigable_nodes = [d for d in details_map.values() if d.investigable]
    investigable_nodes.sort(key=lambda d: (role_rank.get(d.role, 9), -d.tx_count, d.node_id))

    rows: list[dict[str, str | int]] = []
    for d in investigable_nodes:
        tag_disp = f"[{d.user_tag_category}] {d.user_tag}" if d.user_tag else "-"
        rows.append(
            {
                "角色": d.role,
                "人工自訂標籤": tag_disp,
                "地址": d.node_id,
                "交易筆數": d.tx_count,
                "轉入／轉出": f"{d.inbound_count} / {d.outbound_count}",
                "轉入合計": ", ".join(d.inbound_totals) or "-",
                "轉出合計": ", ".join(d.outbound_totals) or "-",
                "涉入態樣": ", ".join(d.patterns) or "-",
            }
        )
    return rows


_INSPECTOR_TEMPLATE = r"""
<style>
html, body {
  margin: 0;
  padding: 0;
  width: 100%;
  height: 100%;
  overflow: hidden;
  background: #ffffff;
}
.card {
  border: none !important;
  margin: 0 !important;
  width: 100% !important;
  height: 100vh !important;
}
#mynetwork {
  width: 100% !important;
  height: 100vh !important;
  border: none !important;
}
div.vis-tooltip {
  max-width: 340px !important;
  white-space: pre-wrap !important;
  word-break: break-all !important;
  font-size: 12px !important;
  line-height: 1.45 !important;
  pointer-events: none !important;
}
#tc-graph-legend {
  position: fixed;
  top: 14px;
  left: 14px;
  background: rgba(15, 23, 42, 0.92);
  color: #f8fafc;
  border: 1px solid #334155;
  border-radius: 10px;
  padding: 10px 12px;
  font-family: "Noto Sans TC", "Microsoft JhengHei", system-ui, sans-serif;
  font-size: 12px;
  line-height: 1.45;
  box-shadow: 0 8px 20px rgba(0, 0, 0, 0.35);
  z-index: 9998;
  max-width: 290px;
}
#tc-graph-legend .tc-legend-header {
  display: flex;
  justify-content: space-between;
  align-items: center;
  gap: 8px;
  margin-bottom: 6px;
}
#tc-graph-legend .tc-legend-title {
  font-weight: 700;
  font-size: 12px;
  color: #e2e8f0;
}
#tc-graph-legend .tc-legend-toggle {
  background: transparent;
  color: #94a3b8;
  border: 1px solid #475569;
  border-radius: 4px;
  font-size: 11px;
  line-height: 1;
  padding: 2px 5px;
  cursor: pointer;
}
#tc-graph-legend .tc-legend-item {
  display: flex;
  align-items: center;
  gap: 8px;
  margin-bottom: 4px;
}
#tc-graph-legend .tc-swatch {
  width: 11px;
  height: 11px;
  border-radius: 50%;
  flex-shrink: 0;
  display: inline-block;
  border: 1px solid rgba(255, 255, 255, 0.35);
}
#tc-graph-toolbar {
  position: fixed;
  bottom: 14px;
  left: 14px;
  right: 14px;
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 6px;
  background: rgba(15, 23, 42, 0.92);
  color: #f8fafc;
  border: 1px solid #334155;
  border-radius: 10px;
  padding: 8px 10px;
  font-family: "Noto Sans TC", "Microsoft JhengHei", system-ui, sans-serif;
  font-size: 12px;
  box-shadow: 0 8px 20px rgba(0, 0, 0, 0.35);
  z-index: 9998;
  pointer-events: auto;
}
#tc-graph-toolbar .tc-tb-btn {
  background: #1e293b;
  color: #e2e8f0;
  border: 1px solid #475569;
  border-radius: 6px;
  padding: 4px 9px;
  font-size: 12px;
  cursor: pointer;
  line-height: 1.3;
}
#tc-graph-toolbar .tc-tb-btn:hover {
  background: #334155;
}
#tc-graph-toolbar .tc-tb-btn.tc-active {
  background: #1d4ed8;
  border-color: #3b82f6;
  color: #ffffff;
  font-weight: 600;
}
#tc-graph-toolbar .tc-tb-sep {
  width: 1px;
  height: 18px;
  background: #475569;
  margin: 0 2px;
}
#tc-graph-toolbar .tc-tb-stat {
  margin-left: auto;
  color: #cbd5e1;
  font-size: 11.5px;
}
#tc-node-inspector {
  position: fixed;
  top: 14px;
  right: 14px;
  width: 340px;
  max-height: calc(100vh - 84px);
  overflow-y: auto;
  background: rgba(15, 23, 42, 0.96);
  color: #f8fafc;
  border: 1px solid #334155;
  border-radius: 10px;
  padding: 14px 16px;
  font-family: "Noto Sans TC", "Microsoft JhengHei", system-ui, sans-serif;
  font-size: 13px;
  line-height: 1.5;
  box-shadow: 0 12px 28px rgba(0, 0, 0, 0.45);
  z-index: 9999;
  display: none;
}
#tc-node-inspector .tc-header {
  display: flex;
  justify-content: space-between;
  align-items: center;
  margin-bottom: 8px;
}
#tc-node-inspector .tc-badge {
  background: #1d4ed8;
  color: #ffffff;
  padding: 2px 8px;
  border-radius: 999px;
  font-size: 12px;
  font-weight: 600;
}
#tc-node-inspector .tc-close {
  background: transparent;
  color: #94a3b8;
  border: none;
  font-size: 16px;
  cursor: pointer;
  padding: 0 4px;
}
#tc-node-inspector .tc-addr {
  background: #1e293b;
  border: 1px solid #334155;
  border-radius: 6px;
  padding: 6px 8px;
  font-family: Consolas, monospace;
  font-size: 11.5px;
  word-break: break-all;
  margin-bottom: 10px;
}
#tc-node-inspector .tc-row {
  margin-bottom: 6px;
  word-break: break-all;
}
#tc-node-inspector .tc-label {
  color: #94a3b8;
  font-size: 11.5px;
}
#tc-node-inspector .tc-tx-list {
  margin: 4px 0 10px 0;
  padding-left: 16px;
  font-family: Consolas, monospace;
  font-size: 11px;
  color: #cbd5e1;
}
#tc-node-inspector .tc-actions {
  display: flex;
  gap: 8px;
  margin-top: 10px;
}
#tc-node-inspector .tc-btn-primary {
  flex: 1;
  background: #e11d48;
  color: #ffffff;
  border: none;
  border-radius: 6px;
  padding: 8px 10px;
  font-weight: 600;
  cursor: pointer;
}
#tc-node-inspector .tc-btn-primary:hover { background: #be123c; }
#tc-node-inspector .tc-btn-secondary {
  background: #334155;
  color: #f8fafc;
  border: none;
  border-radius: 6px;
  padding: 8px 10px;
  cursor: pointer;
}
#tc-node-inspector .tc-hint {
  margin-top: 8px;
  font-size: 11.5px;
  color: #fbbf24;
}
#tc-node-inspector .tc-edge-tx-list {
  display: flex;
  flex-direction: column;
  gap: 6px;
  max-height: 300px;
  overflow-y: auto;
  margin-top: 6px;
  padding-right: 2px;
}
#tc-node-inspector .tc-edge-tx-card {
  background: #1e293b;
  border: 1px solid #334155;
  border-radius: 6px;
  padding: 6px 8px;
  font-size: 11.5px;
  line-height: 1.4;
}
#tc-node-inspector .tc-edge-tx-head {
  display: flex;
  justify-content: space-between;
  align-items: center;
  gap: 6px;
  margin-bottom: 3px;
  font-weight: 600;
  color: #f8fafc;
}
#tc-node-inspector .tc-edge-tx-hash {
  font-family: Consolas, monospace;
  font-size: 10.5px;
  color: #94a3b8;
  word-break: break-all;
}
#tc-node-inspector .tc-mini-btn {
  background: #334155;
  color: #f8fafc;
  border: 1px solid #475569;
  border-radius: 4px;
  padding: 2px 6px;
  font-size: 11px;
  cursor: pointer;
  flex-shrink: 0;
}
#tc-node-inspector .tc-mini-btn:hover { background: #475569; }
#tc-node-inspector .tc-tag-chip {
  display: inline-block;
  background: #4c1d95;
  color: #ede9fe;
  border: 1px solid #7c3aed;
  border-radius: 999px;
  padding: 2px 9px;
  font-size: 11.5px;
  font-weight: 600;
  margin-bottom: 8px;
}
#tc-node-inspector .tc-tag-editor {
  background: #1e293b;
  border: 1px solid #334155;
  border-radius: 6px;
  padding: 8px;
  margin-top: 8px;
  margin-bottom: 8px;
}
#tc-node-inspector .tc-tag-input {
  width: 100%;
  box-sizing: border-box;
  background: #0f172a;
  color: #f8fafc;
  border: 1px solid #475569;
  border-radius: 5px;
  padding: 5px 8px;
  font-size: 12px;
  margin-top: 4px;
  margin-bottom: 6px;
}
#tc-node-inspector .tc-tag-btns {
  display: flex;
  gap: 6px;
}
</style>
<div id="tc-graph-legend" aria-label="圖譜顏色涵義"></div>
<div id="tc-graph-toolbar" aria-label="圖譜排版與篩選控制"></div>
<div id="tc-node-inspector" role="dialog" aria-label="節點詳細資料"></div>
<script id="tc-node-details-data" type="application/json">__NODE_DATA_JSON__</script>
<script id="tc-graph-legend-data" type="application/json">__LEGEND_DATA_JSON__</script>
<script id="tc-graph-bridge-data" type="application/json">__BRIDGE_DATA_JSON__</script>
<script>
(function () {
  var dataEl = document.getElementById("tc-node-details-data");
  var legendDataEl = document.getElementById("tc-graph-legend-data");
  var bridgeDataEl = document.getElementById("tc-graph-bridge-data");
  var legendEl = document.getElementById("tc-graph-legend");
  var toolbarEl = document.getElementById("tc-graph-toolbar");
  var panel = document.getElementById("tc-node-inspector");
  if (!dataEl || !panel) { return; }
  var detailsMap = {};
  var legendItems = [];
  var bridgeData = { nodes: [], edges: [] };
  try { detailsMap = JSON.parse(dataEl.textContent || "{}"); } catch (e) { return; }
  try { legendItems = JSON.parse((legendDataEl && legendDataEl.textContent) || "[]"); } catch (e) {}
  try { bridgeData = JSON.parse((bridgeDataEl && bridgeDataEl.textContent) || '{"nodes":[],"edges":[]}'); } catch (e) {}

  var rawNodes = [];
  var rawEdges = [];
  var viewState = {
    layout: "radial",
    mergeEdges: true,
    onlyFocus: false,
    note: "",
  };

  function clearEl(el) {
    while (el.firstChild) { el.removeChild(el.firstChild); }
  }

  function cloneObj(obj) {
    var out = {};
    for (var k in obj) {
      if (Object.prototype.hasOwnProperty.call(obj, k)) {
        out[k] = obj[k];
      }
    }
    return out;
  }

  function renderLegend() {
    if (!legendEl || !legendItems.length) { return; }
    clearEl(legendEl);
    var header = document.createElement("div");
    header.className = "tc-legend-header";
    var title = document.createElement("span");
    title.className = "tc-legend-title";
    title.textContent = "顏色涵義";
    var body = document.createElement("div");
    var toggle = document.createElement("button");
    toggle.className = "tc-legend-toggle";
    toggle.type = "button";
    toggle.textContent = "收合";
    toggle.onclick = function () {
      var hidden = body.style.display === "none";
      body.style.display = hidden ? "block" : "none";
      header.style.marginBottom = hidden ? "6px" : "0";
      toggle.textContent = hidden ? "收合" : "展開";
    };
    header.appendChild(title);
    header.appendChild(toggle);
    legendEl.appendChild(header);
    for (var i = 0; i < legendItems.length; i++) {
      var row = document.createElement("div");
      row.className = "tc-legend-item";
      var swatch = document.createElement("span");
      swatch.className = "tc-swatch";
      swatch.style.backgroundColor = legendItems[i].color;
      var text = document.createElement("span");
      text.textContent = legendItems[i].label;
      row.appendChild(swatch);
      row.appendChild(text);
      body.appendChild(row);
    }
    legendEl.appendChild(body);
  }
  renderLegend();

  function addRow(parent, labelText, valueText) {
    var row = document.createElement("div");
    row.className = "tc-row";
    var lbl = document.createElement("div");
    lbl.className = "tc-label";
    lbl.textContent = labelText;
    var val = document.createElement("div");
    val.textContent = valueText;
    row.appendChild(lbl);
    row.appendChild(val);
    parent.appendChild(row);
  }

  function setParentReactInput(pwin, input, val) {
    input.focus();
    var prevVal = input.value;
    var setter = Object.getOwnPropertyDescriptor(
      pwin.HTMLInputElement.prototype,
      "value"
    ).set;
    setter.call(input, val);
    if (input._valueTracker) {
      input._valueTracker.setValue(prevVal);
    }
    input.dispatchEvent(new pwin.Event("input", { bubbles: true }));
    input.dispatchEvent(
      new pwin.KeyboardEvent("keydown", {
        key: "Enter",
        code: "Enter",
        keyCode: 13,
        which: 13,
        bubbles: true,
      })
    );
    input.dispatchEvent(new pwin.Event("change", { bubbles: true }));
    input.blur();
  }

  function applyLocalNodeTagDisplay(nodeId, newLabel) {
    var info = detailsMap[nodeId];
    if (info) {
      info.user_tag = newLabel;
      if (!newLabel) {
        info.user_tag_category = "";
        info.user_tag_note = "";
      } else if (!info.user_tag_category) {
        info.user_tag_category = "一般備註";
      }
    }
    for (var i = 0; i < rawNodes.length; i++) {
      if (String(rawNodes[i].id) === String(nodeId)) {
        var baseLbl = rawNodes[i].base_label || rawNodes[i].label || shortId(nodeId);
        rawNodes[i].label = newLabel ? ("[" + newLabel + "]\n" + baseLbl) : baseLbl;
      }
    }
    if (window.nodes && typeof window.nodes.get === "function" && typeof window.nodes.update === "function") {
      var cur = window.nodes.get(nodeId);
      if (cur) {
        var baseL = cur.base_label || shortId(nodeId);
        window.nodes.update({
          id: cur.id,
          label: newLabel ? ("[" + newLabel + "]\n" + baseL) : baseL,
        });
      }
    }
  }

  function triggerParentTagAction(addr, labelText, isDelete, hintEl) {
    var trimmed = String(labelText || "").trim();
    if (!isDelete && !trimmed) {
      hintEl.textContent = "請先輸入標籤名稱。";
      return;
    }
    applyLocalNodeTagDisplay(addr, isDelete ? "" : trimmed);
    try {
      var pwin = window.parent;
      var pdoc = pwin && pwin.document;
      if (!pdoc) { throw new Error("no parent"); }
      var addrInput = pdoc.querySelector('input[aria-label="標籤目標地址"]');
      var labelInput = pdoc.querySelector('input[aria-label="標籤名稱（人工自訂）"]');
      if (!addrInput || !labelInput) { throw new Error("tag inputs not found"); }
      setParentReactInput(pwin, addrInput, addr);
      setParentReactInput(pwin, labelInput, isDelete ? "" : trimmed);

      var targetBtnText = isDelete ? "刪除標籤" : "儲存標籤";
      hintEl.textContent = isDelete ? "正在移除本機標籤..." : "正在儲存標籤至本機...";
      setTimeout(function () {
        var buttons = pdoc.querySelectorAll("button");
        for (var i = 0; i < buttons.length; i++) {
          if ((buttons[i].textContent || "").trim() === targetBtnText) {
            buttons[i].click();
            return;
          }
        }
        hintEl.textContent = "已更新圖譜顯示；請至左側「地址標籤管理」點擊「" + targetBtnText + "」完成保存。";
      }, 450);
    } catch (err) {
      hintEl.textContent = "已暫時更新圖譜顯示；請至左側「地址標籤管理」或下方清單彈窗保存。";
    }
  }

  function triggerParentInvestigate(addr, hintEl) {
    try {
      var pwin = window.parent;
      var pdoc = pwin && pwin.document;
      if (!pdoc) { throw new Error("no parent"); }
      var input = pdoc.querySelector('input[aria-label="目標鏈上地址"]');
      if (!input) { throw new Error("input not found"); }

      setParentReactInput(pwin, input, addr);

      hintEl.textContent = "已填入地址，正在啟動鏈上調查...";
      setTimeout(function () {
        var buttons = pdoc.querySelectorAll("button");
        for (var i = 0; i < buttons.length; i++) {
          if ((buttons[i].textContent || "").indexOf("執行鏈上金流分析") !== -1) {
            buttons[i].click();
            return;
          }
        }
        hintEl.textContent = "已將地址填入左側欄位，請點擊「執行鏈上金流分析」。";
      }, 450);
    } catch (err) {
      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(addr).catch(function () {});
      }
      hintEl.textContent = "已複製地址，請於下方「關聯地址清單」點擊該列進行調查。";
    }
  }

  function showNode(nodeId) {
    var info = detailsMap[nodeId];
    if (!info) { panel.style.display = "none"; return; }
    clearEl(panel);

    var header = document.createElement("div");
    header.className = "tc-header";
    var badge = document.createElement("span");
    badge.className = "tc-badge";
    badge.textContent = info.role;
    if (info.color) {
      badge.style.backgroundColor = info.color;
    }
    var closeBtn = document.createElement("button");
    closeBtn.className = "tc-close";
    closeBtn.type = "button";
    closeBtn.textContent = "✕";
    closeBtn.onclick = function () { panel.style.display = "none"; };
    header.appendChild(badge);
    header.appendChild(closeBtn);
    panel.appendChild(header);

    var addrBox = document.createElement("div");
    addrBox.className = "tc-addr";
    addrBox.textContent = info.node_id;
    panel.appendChild(addrBox);

    if (info.user_tag) {
      var chip = document.createElement("div");
      chip.className = "tc-tag-chip";
      var catPrefix = info.user_tag_category ? ("[" + info.user_tag_category + "] ") : "";
      chip.textContent = "人工自訂標籤：" + catPrefix + info.user_tag;
      panel.appendChild(chip);
      if (info.user_tag_note) {
        addRow(panel, "標籤備註", info.user_tag_note);
      }
    }

    addRow(panel, "涉及交易統計", "共 " + info.tx_count + " 筆（轉入 " + info.inbound_count + " ／ 轉出 " + info.outbound_count + "）");
    addRow(panel, "轉入合計", info.inbound_totals.length ? info.inbound_totals.join("、") : "無");
    addRow(panel, "轉出合計", info.outbound_totals.length ? info.outbound_totals.join("、") : "無");
    addRow(panel, "涉入疑似態樣", info.patterns.length ? info.patterns.join("、") : "無");
    addRow(panel, "時間區間（UTC+8）", info.first_seen_taipei + " ～ " + info.last_seen_taipei);

    if (info.recent_txs.length) {
      var txLbl = document.createElement("div");
      txLbl.className = "tc-label";
      txLbl.textContent = "近期相關交易（最多 5 筆）";
      panel.appendChild(txLbl);
      var ul = document.createElement("ul");
      ul.className = "tc-tx-list";
      for (var i = 0; i < info.recent_txs.length; i++) {
        var li = document.createElement("li");
        var t = info.recent_txs[i];
        li.textContent = "[" + t.direction + "] " + t.amount + " (" + t.tx_hash.slice(0, 12) + "...)";
        ul.appendChild(li);
      }
      panel.appendChild(ul);
    }

    var hint = document.createElement("div");
    hint.className = "tc-hint";

    if (info.investigable) {
      var tagBox = document.createElement("div");
      tagBox.className = "tc-tag-editor";
      var tagLbl = document.createElement("div");
      tagLbl.className = "tc-label";
      tagLbl.textContent = "快速設定人工自訂標籤（保存於本機）";
      var tagInput = document.createElement("input");
      tagInput.className = "tc-tag-input";
      tagInput.type = "text";
      tagInput.maxLength = 60;
      tagInput.placeholder = "輸入自訂標籤名稱（如：待查中繼錢包 A）";
      tagInput.value = info.user_tag || "";
      var tagBtns = document.createElement("div");
      tagBtns.className = "tc-tag-btns";
      var saveTagBtn = document.createElement("button");
      saveTagBtn.className = "tc-mini-btn";
      saveTagBtn.type = "button";
      saveTagBtn.textContent = "儲存標籤";
      saveTagBtn.onclick = function () {
        triggerParentTagAction(info.node_id, tagInput.value, false, hint);
      };
      tagBtns.appendChild(saveTagBtn);
      if (info.user_tag) {
        var delTagBtn = document.createElement("button");
        delTagBtn.className = "tc-mini-btn";
        delTagBtn.type = "button";
        delTagBtn.textContent = "移除標籤";
        delTagBtn.onclick = function () {
          tagInput.value = "";
          triggerParentTagAction(info.node_id, "", true, hint);
        };
        tagBtns.appendChild(delTagBtn);
      }
      tagBox.appendChild(tagLbl);
      tagBox.appendChild(tagInput);
      tagBox.appendChild(tagBtns);
      panel.appendChild(tagBox);
    }

    var actions = document.createElement("div");
    actions.className = "tc-actions";

    if (info.investigable) {
      var invBtn = document.createElement("button");
      invBtn.className = "tc-btn-primary";
      invBtn.type = "button";
      invBtn.textContent = "調查此地址";
      invBtn.onclick = function () { triggerParentInvestigate(info.node_id, hint); };
      actions.appendChild(invBtn);
    }

    var copyBtn = document.createElement("button");
    copyBtn.className = "tc-btn-secondary";
    copyBtn.type = "button";
    copyBtn.textContent = "複製";
    copyBtn.onclick = function () {
      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(info.node_id).catch(function () {});
      }
      hint.textContent = "已複製至剪貼簿。";
    };
    actions.appendChild(copyBtn);
    panel.appendChild(actions);
    panel.appendChild(hint);

    panel.style.display = "block";
  }

  function shortId(val) {
    var s = String(val || "");
    if (s.length <= 18) { return s; }
    return s.slice(0, 8) + "..." + s.slice(-6);
  }

  function showEdge(edgeId) {
    if (!window.edges || typeof window.edges.get !== "function") { return; }
    var edge = window.edges.get(edgeId);
    if (!edge) { panel.style.display = "none"; return; }
    var items = (edge.raw_items && edge.raw_items.length) ? edge.raw_items : [edge];
    clearEl(panel);

    var anyFlagged = Boolean(edge.flagged);
    var patSet = {};
    var patList = [];
    for (var p = 0; p < items.length; p++) {
      if (items[p].flagged) { anyFlagged = true; }
      var pats = items[p].patterns || [];
      for (var q = 0; q < pats.length; q++) {
        if (!patSet[pats[q]]) {
          patSet[pats[q]] = true;
          patList.push(pats[q]);
        }
      }
    }

    var header = document.createElement("div");
    header.className = "tc-header";
    var badge = document.createElement("span");
    badge.className = "tc-badge";
    badge.textContent = items.length > 1
      ? ("同向交易邊（共 " + items.length + " 筆）")
      : "單筆交易邊";
    badge.style.backgroundColor = anyFlagged ? "#dc2626" : (edge.dashes ? "#0f766e" : "#475569");
    var closeBtn = document.createElement("button");
    closeBtn.className = "tc-close";
    closeBtn.type = "button";
    closeBtn.textContent = "✕";
    closeBtn.onclick = function () { panel.style.display = "none"; };
    header.appendChild(badge);
    header.appendChild(closeBtn);
    panel.appendChild(header);

    var hint = document.createElement("div");
    hint.className = "tc-hint";

    var fromId = String(edge.from || "");
    var toId = String(edge.to || "");
    var fromInfo = detailsMap[fromId];
    var toInfo = detailsMap[toId];
    var fromDisplay = (fromInfo && fromInfo.user_tag) ? ("[" + fromInfo.user_tag + "] " + fromId) : fromId;
    var toDisplay = (toInfo && toInfo.user_tag) ? ("[" + toInfo.user_tag + "] " + toId) : toId;
    addRow(panel, "來源地址（From）", fromDisplay);
    addRow(panel, "去向地址（To）", toDisplay);
    addRow(panel, "涉入疑似態樣", patList.length ? patList.join("、") : "無");

    var navActions = document.createElement("div");
    navActions.className = "tc-actions";
    if (fromInfo && fromInfo.investigable) {
      var fromBtn = document.createElement("button");
      fromBtn.className = "tc-btn-primary";
      fromBtn.type = "button";
      fromBtn.textContent = "調查來源";
      fromBtn.onclick = function () { triggerParentInvestigate(fromId, hint); };
      navActions.appendChild(fromBtn);
    }
    if (toInfo && toInfo.investigable && toId !== fromId) {
      var toBtn = document.createElement("button");
      toBtn.className = "tc-btn-secondary";
      toBtn.type = "button";
      toBtn.textContent = "調查去向";
      toBtn.onclick = function () { triggerParentInvestigate(toId, hint); };
      navActions.appendChild(toBtn);
    }
    if (navActions.childNodes.length) {
      panel.appendChild(navActions);
    }
    panel.appendChild(hint);

    var listLbl = document.createElement("div");
    listLbl.className = "tc-label";
    listLbl.style.marginTop = "10px";
    listLbl.textContent = "完整交易明細（共 " + items.length + " 筆，可上下捲動）";
    panel.appendChild(listLbl);

    var listBox = document.createElement("div");
    listBox.className = "tc-edge-tx-list";
    for (var i = 0; i < items.length; i++) {
      (function (txItem, idx) {
        var card = document.createElement("div");
        card.className = "tc-edge-tx-card";
        var head = document.createElement("div");
        head.className = "tc-edge-tx-head";
        var amtSpan = document.createElement("span");
        var amtTxt = (txItem.amount !== undefined ? String(txItem.amount) : "")
          + (txItem.asset_symbol ? (" " + String(txItem.asset_symbol)) : "");
        amtSpan.textContent = "#" + (idx + 1) + "  " + (amtTxt.trim() || "交易");
        head.appendChild(amtSpan);

        var txHash = String(txItem.tx_hash || "");
        if (txHash) {
          var cpBtn = document.createElement("button");
          cpBtn.className = "tc-mini-btn";
          cpBtn.type = "button";
          cpBtn.textContent = "複製 TxHash";
          cpBtn.onclick = function () {
            if (navigator.clipboard && navigator.clipboard.writeText) {
              navigator.clipboard.writeText(txHash).catch(function () {});
            }
            hint.textContent = "已複製 #" + (idx + 1) + " TxHash。";
          };
          head.appendChild(cpBtn);
        }
        card.appendChild(head);

        if (txHash) {
          var hDiv = document.createElement("div");
          hDiv.className = "tc-edge-tx-hash";
          hDiv.textContent = txHash;
          card.appendChild(hDiv);
        }
        var titleLines = String(txItem.title || "").split("\n");
        for (var l = 0; l < titleLines.length; l++) {
          var line = titleLines[l].trim();
          if (line && line.indexOf("TxHash:") !== 0 && line.indexOf("資產：") !== 0) {
            var metaDiv = document.createElement("div");
            metaDiv.className = "tc-label";
            metaDiv.textContent = line;
            card.appendChild(metaDiv);
          }
        }
        listBox.appendChild(card);
      })(items[i], i);
    }
    panel.appendChild(listBox);
    panel.style.display = "block";
  }

  function cleanTitleText(raw) {
    if (typeof raw !== "string") { return raw; }
    return raw
      .replace(/<br\s*\/?>/gi, "\n")
      .replace(/&lt;/g, "<")
      .replace(/&gt;/g, ">")
      .replace(/&amp;/g, "&");
  }

  function normalizeRawSnapshots() {
    if (!window.nodes || !window.edges) { return; }
    if (bridgeData && bridgeData.nodes && typeof window.nodes.add === "function") {
      for (var bn = 0; bn < bridgeData.nodes.length; bn++) {
        var bNode = bridgeData.nodes[bn];
        if (!window.nodes.get(bNode.id)) {
          window.nodes.add(cloneObj(bNode));
        }
      }
    }
    if (bridgeData && bridgeData.edges && typeof window.edges.add === "function") {
      for (var be = 0; be < bridgeData.edges.length; be++) {
        var bEdge = bridgeData.edges[be];
        if (!window.edges.get(bEdge.id)) {
          window.edges.add(cloneObj(bEdge));
        }
      }
    }
    var nItems = window.nodes.get();
    var eItems = window.edges.get();
    rawNodes = [];
    for (var i = 0; i < nItems.length; i++) {
      var n = cloneObj(nItems[i]);
      n.base_label = n.label;
      n.title = cleanTitleText(n.title);
      var info = detailsMap[String(n.id)];
      if (info && info.is_previous_target) {
        var colorObj = {
          background: info.color,
          border: info.is_flagged ? "#dc2626" : "#b45309",
          highlight: {
            background: info.color,
            border: info.is_flagged ? "#dc2626" : "#78350f",
          },
        };
        n.color = colorObj;
        n.borderWidth = info.is_flagged ? 3 : 2;
        n.size = 22;
        n.title = info.role + "\n" + info.node_id;
        if (window.nodeColors) { window.nodeColors[n.id] = colorObj; }
      }
      if (info && info.user_tag) {
        n.label = "[" + info.user_tag + "]\n" + n.base_label;
        var tagLine = "人工自訂標籤：" + info.user_tag;
        n.title = n.title ? (tagLine + "\n" + n.title) : tagLine;
      }
      rawNodes.push(n);
    }
    rawEdges = [];
    for (var j = 0; j < eItems.length; j++) {
      var e = cloneObj(eItems[j]);
      e.title = cleanTitleText(e.title);
      rawEdges.push(e);
    }
  }

  function buildAggregatedEdges(edgeList) {
    var groups = {};
    var order = [];
    var pairSet = {};
    for (var i = 0; i < edgeList.length; i++) {
      var e = edgeList[i];
      var key = String(e.from) + "\u2192" + String(e.to);
      pairSet[key] = true;
      if (!groups[key]) {
        groups[key] = [];
        order.push(key);
      }
      groups[key].push(e);
    }
    var result = [];
    for (var k = 0; k < order.length; k++) {
      var gKey = order[k];
      var list = groups[gKey];
      var first = list[0];
      var revKey = String(first.to) + "\u2192" + String(first.from);
      var hasReverse = Boolean(pairSet[revKey]) && String(first.from) !== String(first.to);
      var smoothCfg = hasReverse
        ? { enabled: true, type: "curvedCW", roundness: 0.18 }
        : { enabled: true, type: "continuous", roundness: 0.08 };
      if (list.length === 1) {
        var single = cloneObj(first);
        single.width = Math.min(4, Math.max(1, Number(single.width) || 1));
        single.smooth = smoothCfg;
        single.label = "";
        single.raw_items = [first];
        result.push(single);
      } else {
        var anyFlagged = false;
        var anyDashed = false;
        for (var m = 0; m < list.length; m++) {
          if (list[m].flagged) { anyFlagged = true; }
          if (list[m].dashes) { anyDashed = true; }
        }
        var header = "同向交易合計：" + list.length + " 筆" + (anyFlagged ? "（含疑似態樣）" : "");
        result.push({
          id: "agg:" + gKey,
          from: first.from,
          to: first.to,
          arrows: "to",
          color: anyFlagged ? "#dc2626" : (first.color || "#94a3b8"),
          dashes: anyDashed,
          flagged: anyFlagged,
          width: Math.min(5, 1 + Math.ceil(Math.log(list.length + 1) / Math.LN2)),
          label: "×" + list.length,
          title: header + "\n" + shortId(first.from) + " → " + shortId(first.to) + "\n點擊此邊檢視完整明細與複製 TxHash",
          smooth: smoothCfg,
          raw_items: list,
        });
      }
    }
    return result;
  }

  function buildVisibleSubset() {
    viewState.note = "";
    if (!viewState.onlyFocus) {
      return { nodes: rawNodes, edges: rawEdges };
    }
    var focusIds = {};
    var focusCount = 0;
    function addFocus(id) {
      var sid = String(id);
      if (!focusIds[sid]) {
        focusIds[sid] = true;
        focusCount += 1;
      }
    }
    for (var i = 0; i < rawNodes.length; i++) {
      var nid = String(rawNodes[i].id);
      var info = detailsMap[nid];
      if (info && (info.role === "目前查詢地址" || info.is_previous_target || info.is_flagged)) {
        addFocus(nid);
      }
    }
    for (var j = 0; j < rawEdges.length; j++) {
      if (rawEdges[j].flagged) {
        addFocus(rawEdges[j].from);
        addFocus(rawEdges[j].to);
      }
    }
    if (focusCount <= 1) {
      viewState.note = "（本案無疑似態樣或歷史地址，顯示全部）";
      return { nodes: rawNodes, edges: rawEdges };
    }
    var fNodes = [];
    for (var a = 0; a < rawNodes.length; a++) {
      if (focusIds[String(rawNodes[a].id)]) { fNodes.push(rawNodes[a]); }
    }
    var fEdges = [];
    for (var b = 0; b < rawEdges.length; b++) {
      if (focusIds[String(rawEdges[b].from)] && focusIds[String(rawEdges[b].to)]) {
        fEdges.push(rawEdges[b]);
      }
    }
    return { nodes: fNodes, edges: fEdges };
  }

  function findCenterNodeId(nodeList, edgeList) {
    for (var i = 0; i < nodeList.length; i++) {
      var info = detailsMap[String(nodeList[i].id)];
      if (info && info.role === "目前查詢地址") {
        return String(nodeList[i].id);
      }
    }
    var deg = {};
    for (var j = 0; j < edgeList.length; j++) {
      var u = String(edgeList[j].from);
      var v = String(edgeList[j].to);
      deg[u] = (deg[u] || 0) + 1;
      deg[v] = (deg[v] || 0) + 1;
    }
    var bestId = nodeList.length ? String(nodeList[0].id) : "";
    var bestDeg = -1;
    for (var k = 0; k < nodeList.length; k++) {
      var nid = String(nodeList[k].id);
      if ((deg[nid] || 0) > bestDeg) {
        bestDeg = deg[nid] || 0;
        bestId = nid;
      }
    }
    return bestId;
  }

  function computeRadialPositions(nodeList, edgeList) {
    var positions = {};
    if (!nodeList.length) { return positions; }
    var centerId = findCenterNodeId(nodeList, edgeList);
    var adj = {};
    var deg = {};
    for (var i = 0; i < nodeList.length; i++) {
      var id0 = String(nodeList[i].id);
      adj[id0] = [];
      deg[id0] = 0;
    }
    for (var j = 0; j < edgeList.length; j++) {
      var u = String(edgeList[j].from);
      var v = String(edgeList[j].to);
      if (adj[u] && adj[v] && u !== v) {
        adj[u].push(v);
        adj[v].push(u);
        deg[u] += 1;
        deg[v] += 1;
      }
    }
    var depth = {};
    depth[centerId] = 0;
    var queue = [centerId];
    var maxDepth = 0;
    while (queue.length) {
      var cur = queue.shift();
      var d = depth[cur];
      var nbrs = adj[cur] || [];
      for (var n = 0; n < nbrs.length; n++) {
        var nxt = nbrs[n];
        if (depth[nxt] === undefined) {
          depth[nxt] = d + 1;
          if (d + 1 > maxDepth) { maxDepth = d + 1; }
          queue.push(nxt);
        }
      }
    }
    var layers = {};
    for (var p = 0; p < nodeList.length; p++) {
      var nid = String(nodeList[p].id);
      var ld = depth[nid] === undefined ? maxDepth + 1 : depth[nid];
      if (!layers[ld]) { layers[ld] = []; }
      layers[ld].push(nid);
    }
    positions[centerId] = { x: 0, y: 0 };
    var angles = {};
    angles[centerId] = 0;

    function nodePriority(id) {
      var info = detailsMap[id];
      if (!info) { return 3; }
      if (info.is_previous_target) { return 0; }
      if (info.is_flagged) { return 1; }
      return 2;
    }

    var prevOuterRadius = 0;
    var layerKeys = Object.keys(layers)
      .map(function (x) { return parseInt(x, 10); })
      .sort(function (a, b) { return a - b; });

    for (var lk = 0; lk < layerKeys.length; lk++) {
      var layerIdx = layerKeys[lk];
      if (layerIdx === 0) { continue; }
      var members = layers[layerIdx];
      if (layerIdx === 1) {
        members.sort(function (a, b) {
          var pa = nodePriority(a);
          var pb = nodePriority(b);
          if (pa !== pb) { return pa - pb; }
          var da = deg[a] || 0;
          var db = deg[b] || 0;
          if (da !== db) { return db - da; }
          return a < b ? -1 : (a > b ? 1 : 0);
        });
      } else {
        var parentAngle = {};
        for (var m = 0; m < members.length; m++) {
          var mid = members[m];
          var nbrList = adj[mid] || [];
          var sx = 0;
          var sy = 0;
          var cnt = 0;
          for (var nb = 0; nb < nbrList.length; nb++) {
            var pId = nbrList[nb];
            if (depth[pId] === layerIdx - 1 && angles[pId] !== undefined) {
              sx += Math.cos(angles[pId]);
              sy += Math.sin(angles[pId]);
              cnt += 1;
            }
          }
          parentAngle[mid] = cnt > 0 ? Math.atan2(sy, sx) : 0;
        }
        members.sort(function (a, b) {
          if (parentAngle[a] !== parentAngle[b]) {
            return parentAngle[a] - parentAngle[b];
          }
          return a < b ? -1 : (a > b ? 1 : 0);
        });
      }

      // Split dense layers (>14 nodes) into concentric sub-rings so labels never collide
      var subRings = [];
      if (members.length <= 14) {
        subRings.push(members);
      } else {
        var offset = 0;
        var cap = 10;
        while (offset < members.length) {
          subRings.push(members.slice(offset, offset + cap));
          offset += cap;
          cap += 6;
        }
      }

      for (var sr = 0; sr < subRings.length; sr++) {
        var ring = subRings[sr];
        var minStep = sr === 0 ? 240 : 185;
        var arcPerNode = 155;
        var circumR = (ring.length * arcPerNode) / (2 * Math.PI);
        var radius = Math.max(prevOuterRadius + minStep, circumR);
        var angleOffset = -Math.PI / 2 + (sr % 2 === 1 ? Math.PI / Math.max(1, ring.length) : 0);
        for (var idx = 0; idx < ring.length; idx++) {
          var theta = angleOffset + (2 * Math.PI * idx) / ring.length;
          var rid = ring[idx];
          angles[rid] = theta;
          positions[rid] = {
            x: Math.round(radius * Math.cos(theta)),
            y: Math.round(radius * Math.sin(theta)),
          };
        }
        prevOuterRadius = radius;
      }
    }
    return positions;
  }

  function applyReadableStyleOptions() {
    window.network.setOptions({
      nodes: {
        font: {
          size: 13,
          color: "#1e293b",
          strokeWidth: 4,
          strokeColor: "#ffffff",
          vadjust: 4,
        },
      },
      edges: {
        arrows: {
          to: { enabled: true, scaleFactor: 0.52 },
        },
        font: {
          size: 11,
          color: "#334155",
          strokeWidth: 3,
          strokeColor: "#ffffff",
          align: "horizontal",
        },
        hoverWidth: 1.5,
        selectionWidth: 1.5,
      },
      interaction: {
        hover: true,
        tooltipDelay: 120,
        dragNodes: true,
        dragView: true,
        zoomView: true,
      },
    });
  }

  function scaleCurrentSpacing(factor) {
    if (!window.network || !window.nodes) { return; }
    window.network.setOptions({ physics: { enabled: false } });
    var posMap = window.network.getPositions();
    var ids = Object.keys(posMap);
    if (!ids.length) { return; }
    var centerId = findCenterNodeId(window.nodes.get(), window.edges.get());
    var cx = posMap[centerId] ? posMap[centerId].x : 0;
    var cy = posMap[centerId] ? posMap[centerId].y : 0;
    var updates = [];
    for (var i = 0; i < ids.length; i++) {
      var id = ids[i];
      updates.push({
        id: id,
        x: Math.round(cx + (posMap[id].x - cx) * factor),
        y: Math.round(cy + (posMap[id].y - cy) * factor),
      });
    }
    window.nodes.update(updates);
    window.network.fit({ animation: { duration: 250 } });
  }

  function renderToolbar(shownNodes, shownEdges, rawEdgeCount) {
    if (!toolbarEl) { return; }
    clearEl(toolbarEl);

    function addBtn(label, active, onClick) {
      var btn = document.createElement("button");
      btn.type = "button";
      btn.className = "tc-tb-btn" + (active ? " tc-active" : "");
      btn.textContent = label;
      btn.onclick = onClick;
      toolbarEl.appendChild(btn);
    }

    function addSep() {
      var sep = document.createElement("span");
      sep.className = "tc-tb-sep";
      toolbarEl.appendChild(sep);
    }

    addBtn("放射狀展開", viewState.layout === "radial", function () {
      viewState.layout = "radial";
      renderGraphState();
    });
    addBtn("力導向排版", viewState.layout === "force", function () {
      viewState.layout = "force";
      renderGraphState();
    });
    addSep();
    addBtn(
      viewState.mergeEdges ? "已合併重複邊" : "合併重複邊",
      viewState.mergeEdges,
      function () {
        viewState.mergeEdges = !viewState.mergeEdges;
        renderGraphState();
      }
    );
    addBtn(
      viewState.onlyFocus ? "僅看疑似／重點" : "篩選疑似／重點",
      viewState.onlyFocus,
      function () {
        viewState.onlyFocus = !viewState.onlyFocus;
        renderGraphState();
      }
    );
    addSep();
    addBtn("拉開間距 +", false, function () { scaleCurrentSpacing(1.3); });
    addBtn("縮回全圖", false, function () {
      if (window.network) { window.network.fit({ animation: { duration: 250 } }); }
    });

    var stat = document.createElement("span");
    stat.className = "tc-tb-stat";
    var edgeDesc = viewState.mergeEdges
      ? shownEdges + " 條合併邊（原 " + rawEdgeCount + " 筆）"
      : shownEdges + " 條逐筆邊";
    stat.textContent = "顯示 " + shownNodes + " 節點｜" + edgeDesc + viewState.note;
    toolbarEl.appendChild(stat);
  }

  function renderGraphState() {
    if (!window.network || !window.nodes || !window.edges) { return; }
    var subset = buildVisibleSubset();
    var displayEdges = viewState.mergeEdges
      ? buildAggregatedEdges(subset.edges)
      : subset.edges.map(function (e) {
          var copy = cloneObj(e);
          copy.width = Math.min(4, Math.max(1, Number(copy.width) || 1));
          copy.smooth = { enabled: true, type: "dynamic" };
          copy.label = "";
          return copy;
        });

    if (typeof window.network.stopSimulation === "function") {
      window.network.stopSimulation();
    }

    if (viewState.layout === "radial") {
      window.network.setOptions({ physics: { enabled: false } });
      var posMap = computeRadialPositions(subset.nodes, displayEdges);
      var positionedNodes = [];
      for (var i = 0; i < subset.nodes.length; i++) {
        var nCopy = cloneObj(subset.nodes[i]);
        var pt = posMap[String(nCopy.id)];
        if (pt) {
          nCopy.x = pt.x;
          nCopy.y = pt.y;
        }
        positionedNodes.push(nCopy);
      }
      window.nodes.clear();
      window.edges.clear();
      window.nodes.add(positionedNodes);
      window.edges.add(displayEdges);
      window.network.fit({ animation: { duration: 250 } });
    } else {
      var freeNodes = subset.nodes.map(function (n) {
        var c = cloneObj(n);
        delete c.x;
        delete c.y;
        return c;
      });
      window.nodes.clear();
      window.edges.clear();
      window.nodes.add(freeNodes);
      window.edges.add(displayEdges);
      window.network.setOptions({
        physics: {
          enabled: true,
          solver: "barnesHut",
          barnesHut: {
            gravitationalConstant: -14000,
            centralGravity: 0.12,
            springLength: 260,
            springConstant: 0.025,
            damping: 0.25,
            avoidOverlap: 1.0,
          },
          stabilization: {
            enabled: true,
            iterations: 260,
            updateInterval: 25,
            fit: true,
          },
        },
      });
      window.network.once("stabilized", function () {
        window.network.setOptions({ physics: { enabled: false } });
        window.network.fit({ animation: { duration: 250 } });
      });
      window.network.stabilize(260);
    }

    renderToolbar(subset.nodes.length, displayEdges.length, subset.edges.length);
  }

  function attach() {
    if (
      typeof window.network === "undefined" ||
      !window.network ||
      typeof window.network.on !== "function" ||
      !window.nodes ||
      !window.edges
    ) {
      setTimeout(attach, 150);
      return;
    }
    if (typeof window.network.stopSimulation === "function") {
      window.network.stopSimulation();
    }
    window.network.setOptions({ physics: { enabled: false } });
    normalizeRawSnapshots();
    applyReadableStyleOptions();
    renderGraphState();
    window.network.on("click", function (params) {
      if (params && params.nodes && params.nodes.length > 0) {
        showNode(String(params.nodes[0]));
      } else if (params && params.edges && params.edges.length > 0) {
        showEdge(String(params.edges[0]));
      } else {
        panel.style.display = "none";
      }
    });
  }
  attach();
})();
</script>
"""


def _build_bridge_graph_payload(
    bridge_transactions: Sequence[EvmTransfer | BtcTransaction],
    details_map: dict[str, NodeDetailView],
) -> dict[str, list[dict[str, object]]]:
    nodes_by_id: dict[str, dict[str, object]] = {}
    edges_out: list[dict[str, object]] = []

    def _ensure_node(node_id: str, *, shape: str = "dot") -> None:
        if node_id in nodes_by_id:
            return
        detail = details_map.get(node_id)
        role = detail.role if detail is not None else "關聯地址"
        color = detail.color if detail is not None else COLOR_PREVIOUS_TARGET
        label = (
            f"TX {node_id[3:13]}..." if node_id.startswith("tx:") else _shorten_node_label(node_id)
        )
        nodes_by_id[node_id] = {
            "id": node_id,
            "label": label,
            "color": color,
            "shape": shape,
            "size": 22 if (detail and detail.is_previous_target) else 18,
            "role": role,
            "title": f"{role}\n{node_id}",
        }

    for idx, tx in enumerate(bridge_transactions):
        time_str = format_time_taipei(tx.block_time)
        if isinstance(tx, EvmTransfer):
            src_id = _node_key(tx.from_addr)
            dst_id = _node_key(tx.to_addr) if tx.to_addr is not None else "<contract-creation>"
            _ensure_node(src_id)
            _ensure_node(dst_id)
            safe_symbol = _sanitize_symbol(tx.asset_symbol)
            amt_str = _format_decimal_clean(tx.amount)
            edges_out.append(
                {
                    "id": f"bridge:evm:{tx.tx_hash}:{tx.log_index}:{idx}",
                    "from": src_id,
                    "to": dst_id,
                    "arrows": "to",
                    "color": COLOR_PREVIOUS_TARGET,
                    "dashes": True,
                    "flagged": False,
                    "patterns": [],
                    "tx_hash": tx.tx_hash,
                    "asset_symbol": safe_symbol,
                    "amount": amt_str,
                    "width": 2,
                    "title": (
                        f"跨頁歷史關聯交易（早於本頁最近筆數時間窗）\n"
                        f"TxHash: {tx.tx_hash}\n"
                        f"資產：{safe_symbol} | 金額：{amt_str}\n"
                        f"時間：{time_str}"
                    ),
                }
            )
        elif isinstance(tx, BtcTransaction):
            hub_id = f"tx:{tx.tx_hash}"
            _ensure_node(hub_id, shape="box")
            for leg in tx.inputs:
                src_id = _node_key(leg.address) if leg.address else "<non-standard-script>"
                _ensure_node(src_id)
                edges_out.append(
                    {
                        "id": f"bridge:btc:in:{tx.tx_hash}:{leg.index}:{idx}",
                        "from": src_id,
                        "to": hub_id,
                        "arrows": "to",
                        "color": COLOR_PREVIOUS_TARGET,
                        "dashes": True,
                        "flagged": False,
                        "patterns": [],
                        "tx_hash": tx.tx_hash,
                        "asset_symbol": "SAT",
                        "amount": str(leg.value_sat),
                        "width": 2,
                        "title": (
                            f"跨頁歷史 UTXO 關聯邊（輸入 #{leg.index}）\n"
                            f"TxHash: {tx.tx_hash}\n"
                            f"金額：{leg.value_sat} sat\n"
                            f"時間：{time_str}"
                        ),
                    }
                )
            for leg in tx.outputs:
                dst_id = _node_key(leg.address) if leg.address else "<non-standard-script>"
                _ensure_node(dst_id)
                edges_out.append(
                    {
                        "id": f"bridge:btc:out:{tx.tx_hash}:{leg.index}:{idx}",
                        "from": hub_id,
                        "to": dst_id,
                        "arrows": "to",
                        "color": COLOR_PREVIOUS_TARGET,
                        "dashes": True,
                        "flagged": False,
                        "patterns": [],
                        "tx_hash": tx.tx_hash,
                        "asset_symbol": "SAT",
                        "amount": str(leg.value_sat),
                        "width": 2,
                        "title": (
                            f"跨頁歷史 UTXO 關聯邊（輸出 #{leg.index}）\n"
                            f"TxHash: {tx.tx_hash}\n"
                            f"金額：{leg.value_sat} sat\n"
                            f"時間：{time_str}"
                        ),
                    }
                )

    return {"nodes": list(nodes_by_id.values()), "edges": edges_out}


def inject_graph_node_inspector(
    graph_html: str,
    details_map: dict[str, NodeDetailView],
    *,
    chain: Chain = Chain.ETHEREUM,
    bridge_transactions: Sequence[EvmTransfer | BtcTransaction] = (),
) -> str:
    """Attach a DOM-textContent-only click inspector popup, color legend, and previous-target styling."""
    serialized_map = {
        node_id: {
            "node_id": d.node_id,
            "investigable": d.investigable,
            "role": d.role,
            "color": d.color,
            "is_previous_target": d.is_previous_target,
            "is_flagged": d.is_flagged,
            "inbound_count": d.inbound_count,
            "outbound_count": d.outbound_count,
            "tx_count": d.tx_count,
            "inbound_totals": list(d.inbound_totals),
            "outbound_totals": list(d.outbound_totals),
            "patterns": list(d.patterns),
            "first_seen_taipei": d.first_seen_taipei,
            "last_seen_taipei": d.last_seen_taipei,
            "user_tag": d.user_tag,
            "user_tag_category": d.user_tag_category,
            "user_tag_note": d.user_tag_note,
            "recent_txs": [
                {
                    "tx_hash": tx["TxHash"],
                    "direction": tx["方向"],
                    "amount": tx["金額"],
                }
                for tx in d.related_txs[:5]
            ],
        }
        for node_id, d in details_map.items()
    }
    legend_payload = [
        {"color": color, "label": label} for color, label in build_graph_legend_items(chain)
    ]

    def _safe_json(obj: object) -> str:
        return (
            json.dumps(obj, ensure_ascii=False)
            .replace("<", "\\u003c")
            .replace(">", "\\u003e")
            .replace("&", "\\u0026")
        )

    bridge_payload = (
        _build_bridge_graph_payload(bridge_transactions, details_map)
        if bridge_transactions
        else {"nodes": [], "edges": []}
    )

    snippet = (
        _INSPECTOR_TEMPLATE.replace("__NODE_DATA_JSON__", _safe_json(serialized_map))
        .replace("__LEGEND_DATA_JSON__", _safe_json(legend_payload))
        .replace("__BRIDGE_DATA_JSON__", _safe_json(bridge_payload))
    )
    if "</body>" in graph_html:
        return graph_html.replace("</body>", snippet + "\n</body>", 1)
    return graph_html + snippet
