#!/usr/bin/env python3
"""Deterministically build synthetic demo assets for the GitHub Pages showcase site.

Uses ONLY synthetic golden cases under ``tests/golden/cases/`` (SKILL.md §4-B-8:
zero real cases, zero victim data, zero secrets).
"""

from __future__ import annotations

import sys
from datetime import UTC, datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tracecopilot.config import load_rule_config  # noqa: E402  # sys.path set above for standalone script
from tracecopilot.detect import run_detectors  # noqa: E402  # sys.path set above for standalone script
from tracecopilot.domain import CaseBundle, EvidenceRef, LLMExplanation, RedFlag  # noqa: E402  # sys.path set above
from tracecopilot.graph import build_transaction_graph, render_pyvis_html  # noqa: E402  # sys.path set above
from tracecopilot.grounding import verify_explanation  # noqa: E402  # sys.path set above
from tracecopilot.report import export_report_pdf  # noqa: E402  # sys.path set above
from tracecopilot.ui import build_node_details_map, inject_graph_node_inspector  # noqa: E402  # sys.path set above

FIXED_DEMO_TIME = datetime(2026, 11, 24, 12, 0, 0, tzinfo=UTC)


def _load_golden_bundle(case_name: str) -> CaseBundle:
    bundle_path = ROOT / "tests" / "golden" / "cases" / case_name / "bundle.json"
    return CaseBundle.model_validate_json(bundle_path.read_text(encoding="utf-8"))


def main() -> int:
    site_dir = ROOT / "site"
    site_dir.mkdir(parents=True, exist_ok=True)
    rules_cfg = load_rule_config(ROOT / "config" / "rules.toml")

    # 1. Synthetic Ethereum Smurfing / Peel-Chain demo graph + grounded sample STR PDF
    evm_bundle = _load_golden_bundle("evm_smurfing_hit")
    evm_findings, evm_score = run_detectors(evm_bundle, rules_cfg)
    evm_graph, _evm_meta = build_transaction_graph(evm_bundle, evm_findings)
    raw_evm_html = render_pyvis_html(evm_graph, height="640px", width="100%")
    evm_details = build_node_details_map(evm_bundle, evm_findings)
    interactive_evm_html = inject_graph_node_inspector(
        raw_evm_html,
        evm_details,
        chain=evm_bundle.chain,
    )
    (site_dir / "demo_evm_graph.html").write_text(interactive_evm_html, encoding="utf-8")

    # Build a synthetic grounded explanation strictly referencing real synthetic golden txs
    first_tx = evm_bundle.transactions[0]
    synthetic_explanation = LLMExplanation(
        case_summary_zh=(
            "此合成展示案件呈現短時間內由目標地址向多個不同地址分散轉出之疑似拆分態樣，"
            "以下列出經確定性程式逐筆核對通過之交易佐證供專責人員複核。"
        ),
        red_flags=[
            RedFlag(
                pattern="smurfing",
                explanation_zh=(
                    f"合成測試交易 {first_tx.tx_hash} 屬於短時間密集轉出序列之一筆，"
                    "符合拆分打散暫定規則特徵，建議專責人員結合業務背景複核。"
                ),
                evidence=[
                    EvidenceRef(
                        tx_hash=first_tx.tx_hash,
                        amount=str(getattr(first_tx, "amount", "0")),
                    )
                ],
            )
        ],
    )
    grounding = verify_explanation(evm_bundle, synthetic_explanation)
    export_report_pdf(
        bundle=evm_bundle,
        findings=evm_findings,
        risk_score=evm_score,
        output_path=site_dir / "sample_draft_str.pdf",
        explanation=synthetic_explanation,
        grounding=grounding,
        generated_at=FIXED_DEMO_TIME,
    )

    # 2. Synthetic Bitcoin UTXO multi-I/O peel chain demo graph
    btc_bundle = _load_golden_bundle("btc_multi_io_peel_chain")
    btc_findings, _btc_score = run_detectors(btc_bundle, rules_cfg)
    btc_graph, _btc_meta = build_transaction_graph(btc_bundle, btc_findings)
    raw_btc_html = render_pyvis_html(btc_graph, height="640px", width="100%")
    btc_details = build_node_details_map(btc_bundle, btc_findings)
    interactive_btc_html = inject_graph_node_inspector(
        raw_btc_html,
        btc_details,
        chain=btc_bundle.chain,
    )
    (site_dir / "demo_btc_graph.html").write_text(interactive_btc_html, encoding="utf-8")

    print(
        "Built GitHub Pages demo assets in site/: demo_evm_graph.html, demo_btc_graph.html, sample_draft_str.pdf"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
