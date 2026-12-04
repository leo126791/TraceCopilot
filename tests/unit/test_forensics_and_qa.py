"""Unit and adversarial tests for the 7 advanced forensic features (ADR-0009):
1. Timeline / burst chart (UTC+8, 15m/1h/1d)
2. Multi-dimensional transaction filter (asset, direction, Decimal min amount, noise toggle)
3. Address poisoning lookalike + zero-value + micro-dust detection
4. Standardized digital evidence package (UTF-8 BOM CSV + formula guard + SHA-256 manifest + ZIP)
5. Interactive Case Q&A (deterministic stats + grounding-gated LLM + adversarial hallucination block)
6. Proportional (haircut) Decimal flow shares + CoinJoin-guarded BTC co-spend clustering
7. Offline OFAC SDN sanctions screening + local custom watchlist CRUD
"""

from __future__ import annotations

import hashlib
import io
import zipfile
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from pathlib import Path

import pytest

from tests.unit.test_ui import _FakeStreamlit
from tracecopilot.config import AppConfig, DataSourceConfig, LLMConfig, RuleConfig
from tracecopilot.detect import (
    ForensicsThresholds,
    load_forensics_thresholds,
    load_ofac_watchlist,
    run_forensics_analysis,
)
from tracecopilot.domain import (
    BtcLeg,
    BtcTransaction,
    CaseBundle,
    Chain,
    Coverage,
    EvidenceRef,
    EvmTransfer,
    Finding,
    PipelineResult,
    Provenance,
)
from tracecopilot.llm import CaseQAAnswer, FakeLLMClient, LLMOutputInvalid, LLMUnavailable
from tracecopilot.pipeline import (
    PRESET_QA_QUESTIONS,
    add_custom_watchlist_addresses,
    analyze_case_forensics,
    answer_case_question,
    build_evidence_package,
    delete_custom_watchlist_address,
    load_custom_watchlist,
    upsert_address_tag,
)
from tracecopilot.ui import (
    app as ui_app,
)
from tracecopilot.ui import (
    build_btc_cluster_rows,
    build_coinjoin_rows,
    build_custom_watchlist_rows,
    build_digest_rows,
    build_dust_poison_rows,
    build_flow_share_rows,
    build_timeline_view,
    build_watchlist_hit_rows,
    filter_case_transactions,
    list_case_assets,
    parse_min_amount_input,
)

T0 = datetime(2026, 11, 20, 4, 0, 0, tzinfo=UTC)
TARGET_ETH = "0x1234" + "0" * 32 + "abcd"
LEGIT_PEER = "0x9876" + "1" * 32 + "ef01"
POISON_PEER = (
    "0x9876" + "2" * 32 + "ef01"
)  # shares prefix '9876' and suffix 'ef01' with LEGIT_PEER!
HOP2_PEER = (
    "0x8589427373d6d84e98730d7795d8f6f8731fda16"  # Official OFAC SDN entry in config/ofac_sdn.toml
)

TX_IN_1 = "0x" + "1" * 64
TX_OUT_LEGIT = "0x" + "2" * 64
TX_POISON_ZERO = "0x" + "3" * 64
TX_DUST = "0x" + "4" * 64
TX_HOP2 = "0x" + "5" * 64
TX_FABRICATED = "0x" + "f" * 64


def _prov(api: str = "etherscan_v2:tokentx") -> Provenance:
    return Provenance(source_api=api, fetched_at=T0, raw_ref="sha256:forensics-test")


def _rich_evm_bundle() -> CaseBundle:
    return CaseBundle(
        case_id="case-forensics-evm",
        chain=Chain.ETHEREUM,
        target_address=TARGET_ETH,
        transactions=[
            # Inbound 1000 USDT from sender A
            EvmTransfer(
                tx_hash=TX_IN_1,
                log_index=0,
                block_time=T0,
                from_addr="0xaaaa" + "3" * 32 + "1111",
                to_addr=TARGET_ETH,
                asset_symbol="USDT",
                asset_contract="0xdac17f958d2ee523a2206206994597c13d831ec7",
                decimals=6,
                amount_raw="1000000000",
                amount=Decimal("1000"),
                provenance=_prov(),
            ),
            # Outbound 750 USDT to LEGIT_PEER (75% of 1000 total outbound)
            EvmTransfer(
                tx_hash=TX_OUT_LEGIT,
                log_index=0,
                block_time=T0 + timedelta(minutes=10),
                from_addr=TARGET_ETH,
                to_addr=LEGIT_PEER,
                asset_symbol="USDT",
                asset_contract="0xdac17f958d2ee523a2206206994597c13d831ec7",
                decimals=6,
                amount_raw="750000000",
                amount=Decimal("750"),
                provenance=_prov(),
            ),
            # Outbound 250 USDT to HOP2_PEER (OFAC SDN hit, 25% of 1000 total outbound)
            EvmTransfer(
                tx_hash="0x" + "6" * 64,
                log_index=0,
                block_time=T0 + timedelta(minutes=12),
                from_addr=TARGET_ETH,
                to_addr=HOP2_PEER,
                asset_symbol="USDT",
                asset_contract="0xdac17f958d2ee523a2206206994597c13d831ec7",
                decimals=6,
                amount_raw="250000000",
                amount=Decimal("250"),
                provenance=_prov(),
            ),
            # Zero-value transfer from lookalike POISON_PEER (address poisoning + zero-value!)
            EvmTransfer(
                tx_hash=TX_POISON_ZERO,
                log_index=1,
                block_time=T0 + timedelta(minutes=20),
                from_addr=POISON_PEER,
                to_addr=TARGET_ETH,
                asset_symbol="USDT",
                asset_contract="0xdac17f958d2ee523a2206206994597c13d831ec7",
                decimals=6,
                amount_raw="0",
                amount=Decimal("0"),
                provenance=_prov(),
            ),
            # Micro-dust ETH transfer (0.005 ETH <= 0.01 threshold)
            EvmTransfer(
                tx_hash=TX_DUST,
                log_index=None,
                block_time=T0 + timedelta(minutes=25),
                from_addr="0xbbbb" + "4" * 32 + "2222",
                to_addr=TARGET_ETH,
                asset_symbol="ETH",
                asset_contract=None,
                decimals=18,
                amount_raw="5000000000000000",
                amount=Decimal("0.005"),
                provenance=_prov("etherscan_v2:txlist"),
            ),
            # 2nd-hop transfer: LEGIT_PEER -> HOP2_PEER (500 USDT out of 500 observed = 100% of 75% = 75.00%)
            EvmTransfer(
                tx_hash=TX_HOP2,
                log_index=0,
                block_time=T0 + timedelta(minutes=40),
                from_addr=LEGIT_PEER,
                to_addr=HOP2_PEER,
                asset_symbol="USDT",
                asset_contract="0xdac17f958d2ee523a2206206994597c13d831ec7",
                decimals=6,
                amount_raw="500000000",
                amount=Decimal("500"),
                provenance=_prov(),
            ),
        ],
        coverage=Coverage(
            requested=50,
            returned=6,
            complete=True,
            oldest=T0,
            newest=T0 + timedelta(minutes=40),
            notes=[],
        ),
    )


def test_poisoning_dust_proportional_shares_and_ofac_screening() -> None:
    bundle = _rich_evm_bundle()
    thresholds = load_forensics_thresholds()
    ofac = load_ofac_watchlist()
    assert thresholds.dust_provisional is True
    assert len(ofac) >= 5

    analysis = run_forensics_analysis(bundle, thresholds=thresholds, watchlist_entries=ofac)

    # 1. Poisoning + zero-value + dust detected cleanly
    alert_types = {a.alert_type for a in analysis.dust_poison_alerts}
    assert "zero_value_transfer" in alert_types
    assert "micro_dust_transfer" in alert_types
    assert "address_poisoning_lookalike" in alert_types
    lookalike = next(
        a for a in analysis.dust_poison_alerts if a.alert_type == "address_poisoning_lookalike"
    )
    assert lookalike.suspect_address == POISON_PEER
    assert lookalike.mimicked_address == LEGIT_PEER
    assert len(analysis.noisy_tx_keys) == 2

    # 2. Exact Decimal proportional outbound shares (75.00% + 25.00% = 100.00%)
    usdt_out = [s for s in analysis.outbound_shares if s.asset_symbol == "USDT"]
    assert [(s.counterparty, s.share_pct) for s in usdt_out] == [
        (LEGIT_PEER, Decimal("75.00")),
        (HOP2_PEER, Decimal("25.00")),
    ]
    # 2-hop proportional share: 75% * (500/500) = 75.00%
    assert len(analysis.downstream_2hop_shares) == 1
    assert analysis.downstream_2hop_shares[0].counterparty == HOP2_PEER
    assert analysis.downstream_2hop_shares[0].via_address == LEGIT_PEER
    assert analysis.downstream_2hop_shares[0].share_pct == Decimal("75.00")

    # 3. Offline OFAC SDN hit detected with neutral review wording (zero accusatory terms)
    assert len(analysis.watchlist_hits) == 1
    hit = analysis.watchlist_hits[0]
    assert hit.address == HOP2_PEER
    assert hit.role == "交易對手地址"
    assert "OFAC SDN" in hit.review_note_zh
    for forbidden in ("洗錢者", "犯罪者", "確認洗錢", "詐騙集團", "某交易所"):
        assert forbidden not in hit.review_note_zh

    # View-model table formatters produce expected columns
    assert build_watchlist_hit_rows(analysis.watchlist_hits)
    assert build_dust_poison_rows(analysis.dust_poison_alerts)
    assert build_flow_share_rows(analysis.outbound_shares)
    assert build_flow_share_rows(analysis.downstream_2hop_shares, include_via=True)


def test_btc_cospend_clustering_coinjoin_guard_and_utxo_proportional_shares() -> None:
    btc_target = "bc1qtarget0000000000000000000000000000abcd"
    btc_sibling = "bc1qsibling000000000000000000000000000ef01"
    btc_recv_a = "bc1qrecva000000000000000000000000000001111"
    btc_recv_b = "bc1qrecvb000000000000000000000000000002222"

    # Tx 1: Co-spend of btc_target (60,000 sat) + btc_sibling (40,000 sat) -> recv_a (75,000) + recv_b (25,000)
    tx_cospend = BtcTransaction(
        tx_hash="a" * 64,
        confirmed=True,
        block_time=T0,
        inputs=[
            BtcLeg(index=0, address=btc_target, value_sat=60_000),
            BtcLeg(index=1, address=btc_sibling, value_sat=40_000),
        ],
        outputs=[
            BtcLeg(index=0, address=btc_recv_a, value_sat=75_000),
            BtcLeg(index=1, address=btc_recv_b, value_sat=25_000),
        ],
        provenance=_prov("blockstream_esplora:address_txs"),
    )
    # Tx 2: Suspected CoinJoin (3 distinct inputs, 3 equal 50,000 sat outputs) -> MUST NOT cluster!
    tx_coinjoin = BtcTransaction(
        tx_hash="b" * 64,
        confirmed=True,
        block_time=T0 + timedelta(hours=2),
        inputs=[
            BtcLeg(index=0, address=btc_target, value_sat=55_000),
            BtcLeg(index=1, address="bc1qcjpeer10000000000000000000000000003333", value_sat=55_000),
            BtcLeg(index=2, address="bc1qcjpeer20000000000000000000000000004444", value_sat=55_000),
        ],
        outputs=[
            BtcLeg(index=0, address="bc1qcjout100000000000000000000000000005555", value_sat=50_000),
            BtcLeg(index=1, address="bc1qcjout200000000000000000000000000006666", value_sat=50_000),
            BtcLeg(index=2, address="bc1qcjout300000000000000000000000000007777", value_sat=50_000),
        ],
        provenance=_prov("blockstream_esplora:address_txs"),
    )
    # Tx 3: Micro-dust BTC output (546 sat <= 1000 sat) + unconfirmed tx
    tx_dust = BtcTransaction(
        tx_hash="c" * 64,
        confirmed=False,
        block_time=None,
        inputs=[BtcLeg(index=0, address=btc_recv_a, value_sat=2_000)],
        outputs=[BtcLeg(index=0, address=btc_target, value_sat=546)],
        provenance=_prov("blockstream_esplora:address_txs"),
    )

    btc_bundle = CaseBundle(
        case_id="case-forensics-btc",
        chain=Chain.BITCOIN,
        target_address=btc_target,
        transactions=[tx_cospend, tx_coinjoin, tx_dust],
        coverage=Coverage(
            requested=25,
            returned=3,
            complete=True,
            oldest=T0,
            newest=T0 + timedelta(hours=2),
            notes=[],
        ),
    )

    analysis = run_forensics_analysis(btc_bundle, thresholds=ForensicsThresholds())
    # Co-spend clustered ONLY btc_target + btc_sibling; CoinJoin peers were excluded!
    assert len(analysis.btc_clusters) == 1
    assert set(analysis.btc_clusters[0].addresses) == {btc_target, btc_sibling}
    assert analysis.btc_clusters[0].includes_target is True
    assert len(analysis.suspected_coinjoins) == 1
    assert analysis.suspected_coinjoins[0].tx_hash == "b" * 64

    assert build_btc_cluster_rows(analysis.btc_clusters)
    assert build_coinjoin_rows(analysis.suspected_coinjoins)


def test_timeline_chart_and_multidimensional_filters() -> None:
    bundle = _rich_evm_bundle()
    analysis = run_forensics_analysis(bundle)

    assert list_case_assets(bundle) == ["ETH", "USDT"]
    assert parse_min_amount_input("  ") == Decimal(0)
    assert parse_min_amount_input("100.5") == Decimal("100.5")
    with pytest.raises(ValueError, match="最低金額"):
        parse_min_amount_input("not-a-number")
    with pytest.raises(ValueError, match="小於 0"):
        parse_min_amount_input("-5")

    # Hide noise removes the zero-value poisoning tx and 0.005 ETH dust tx (6 -> 4 txs)
    clean_txs = filter_case_transactions(
        bundle,
        hide_noisy=True,
        noisy_tx_keys=analysis.noisy_tx_keys,
    )
    assert len(clean_txs) == 4

    # Outbound + min_amount 500 -> keeps only the 750 USDT outbound transfer!
    big_out = filter_case_transactions(
        bundle,
        selected_assets=["USDT"],
        direction="outbound",
        min_amount=Decimal("500"),
    )
    assert [t.tx_hash for t in big_out] == [TX_OUT_LEGIT]

    # Timeline auto-picks 15m granularity for a 40-minute span, and supports 1h / 1d explicitly.
    tl_auto = build_timeline_view(bundle, granularity="auto", focus_asset="USDT")
    assert tl_auto.granularity_used == "15m"
    assert tl_auto.peak_tx_count >= 2
    assert len(tl_auto.chart_rows) >= 2

    tl_day = build_timeline_view(bundle, granularity="1d", focus_asset="USDT")
    assert tl_day.granularity_used == "1d"
    assert len(tl_day.table_rows) == 1


def test_custom_watchlist_crud_and_evidence_pack_sha256_integrity(tmp_path: Path) -> None:
    bundle = _rich_evm_bundle()
    custom_peer = "0xaaaa" + "3" * 32 + "1111"

    with pytest.raises(ValueError, match="有效"):
        add_custom_watchlist_addresses(tmp_path, chain=Chain.ETHEREUM, raw_addresses_text=" , \n ")

    added = add_custom_watchlist_addresses(
        tmp_path,
        chain=Chain.ETHEREUM,
        raw_addresses_text=f"{custom_peer}\n0xdeadbeef00000000000000000000000000000000",
        designation="=危險公式前綴測試_人工觀察名單",
    )
    assert added == 2
    assert len(load_custom_watchlist(tmp_path)) == 2
    assert build_custom_watchlist_rows(load_custom_watchlist(tmp_path))

    forensics = analyze_case_forensics(bundle, data_dir=tmp_path)
    # Hits BOTH official OFAC (HOP2_PEER) AND local custom watchlist (custom_peer)!
    hit_addrs = {h.address for h in forensics.watchlist_hits}
    assert HOP2_PEER in hit_addrs
    assert custom_peer in hit_addrs

    upsert_address_tag(tmp_path, address=LEGIT_PEER, label="=對手標籤測試", category="一般對手地址")
    from tracecopilot.pipeline import load_address_tags

    tags = load_address_tags(tmp_path)

    pdf_file = tmp_path / "draft.pdf"
    pdf_file.write_bytes(b"%PDF-1.7 test-bytes")
    graph_file = tmp_path / "graph.html"
    graph_file.write_text("<html></html>", encoding="utf-8")

    result = PipelineResult(
        status="ok",
        bundle=bundle,
        findings=[
            Finding(
                pattern="smurfing",
                tx_hashes=[TX_OUT_LEGIT],
                addresses=[TARGET_ETH, LEGIT_PEER],
                params={"tx_count": 2},
                score_contribution=30,
                rule_version="0.1.0",
                provisional=True,
            )
        ],
        risk_score=30,
        report_pdf_path=str(pdf_file),
        graph_html_path=str(graph_file),
    )

    pkg = build_evidence_package(
        result,
        forensics,
        user_tags=tags,
        generated_at=T0,
    )
    # UTF-8 BOM check + CSV formula-injection neutralization ("'=...")
    assert pkg.transactions_csv_bytes.startswith(b"\xef\xbb\xbf")
    tx_csv_text = pkg.transactions_csv_bytes.decode("utf-8-sig")
    assert (
        "'[一般對手地址]" not in tx_csv_text
    )  # '[' is safe, '=' at start gets escaped in alerts CSV!
    alerts_csv_text = pkg.alerts_csv_bytes.decode("utf-8-sig")
    assert "watchlist_hit" in alerts_csv_text
    assert "rule_finding" in alerts_csv_text
    assert "內部輔助文書，非正式申報，須經專責人員複核" in pkg.manifest_txt

    # Formula-prefix injection in CaseBundle fields is neutralized with a leading apostrophe.
    inj_res = result.model_copy(
        update={"bundle": bundle.model_copy(update={"case_id": "=CMD_INJECT"})}
    )
    inj_pkg = build_evidence_package(inj_res, forensics, generated_at=T0)
    assert "'=CMD_INJECT" in inj_pkg.transactions_csv_bytes.decode("utf-8-sig")

    # Every SHA-256 digest in pkg.digests matches the exact bytes inside pkg.zip_bytes!
    with zipfile.ZipFile(io.BytesIO(pkg.zip_bytes), "r") as zf:
        names = set(zf.namelist())
        for d in pkg.digests:
            assert d.filename in names
            actual_sha = hashlib.sha256(zf.read(d.filename)).hexdigest()
            assert actual_sha == d.sha256

    assert build_digest_rows(pkg.digests)
    assert delete_custom_watchlist_address(tmp_path, custom_peer) is True
    assert delete_custom_watchlist_address(tmp_path, custom_peer) is False


def test_interactive_case_qa_deterministic_and_grounding_gate(tmp_path: Path) -> None:
    bundle = _rich_evm_bundle()
    forensics = run_forensics_analysis(bundle)
    result = PipelineResult(status="ok", bundle=bundle, findings=[], risk_score=0)
    cfg = AppConfig(
        data_sources=DataSourceConfig(),
        llm=LLMConfig(provider="none"),
        rules=RuleConfig(),
        data_dir=tmp_path,
    )

    with pytest.raises(ValueError, match="問題"):
        answer_case_question("   ", result, forensics, cfg)

    # 1. All 4 preset questions work 100% deterministically when LLM_PROVIDER=none
    for q in PRESET_QA_QUESTIONS:
        resp = answer_case_question(q, result, forensics, cfg)
        assert resp.deterministic_summary_zh
        assert resp.verified_llm_answer_zh is None
        assert resp.needs_human_review is False

    # 2. Grounded LLM Q&A: valid EvidenceRef passes grounding gate!
    valid_qa = CaseQAAnswer(
        answer_zh=f"本案單筆最大轉出交易為 {TX_OUT_LEGIT}，金額 750 USDT，建議專責人員複核。",
        evidence=[
            EvidenceRef(
                tx_hash=TX_OUT_LEGIT,
                log_index=0,
                amount="750",
                asset_symbol="USDT",
            )
        ],
    )
    ok_client = FakeLLMClient([valid_qa.model_dump_json()])
    verified_resp = answer_case_question(
        "單筆最大交易為何？",
        result,
        forensics,
        cfg,
        llm_client=ok_client,
    )
    assert verified_resp.verified_llm_answer_zh == valid_qa.answer_zh
    assert verified_resp.verified_tx_hashes == (TX_OUT_LEGIT,)
    assert verified_resp.needs_human_review is False

    # 3. Adversarial LLM Q&A: fabricated TxHash in answer text is BLOCKED by grounding gate!
    hallucinated_qa = CaseQAAnswer(
        answer_zh=f"發現另一筆隱藏交易 {TX_FABRICATED} 金額 99999 USDT。",
        evidence=[],
    )
    bad_client = FakeLLMClient([hallucinated_qa.model_dump_json()])
    blocked_resp = answer_case_question(
        "有無其他交易？",
        result,
        forensics,
        cfg,
        llm_client=bad_client,
    )
    assert blocked_resp.verified_llm_answer_zh is None
    assert blocked_resp.needs_human_review is True
    assert "待人工複核" in blocked_resp.llm_status_zh
    # Deterministic summary is STILL intact!
    assert blocked_resp.deterministic_summary_zh

    # 4. LLMUnavailable / LLMOutputInvalid degrades gracefully to deterministic stats
    down_client = FakeLLMClient([LLMUnavailable("timeout"), LLMOutputInvalid("bad")])
    degraded_resp = answer_case_question(
        "統計各幣別總額",
        result,
        forensics,
        cfg,
        llm_client=down_client,
    )
    assert degraded_resp.verified_llm_answer_zh is None
    assert degraded_resp.needs_human_review is False
    assert "降級" in degraded_resp.llm_status_zh


def test_ui_renders_all_new_forensic_tabs_qa_and_watchlist_actions(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    bundle = _rich_evm_bundle()
    res = PipelineResult(status="ok", bundle=bundle, findings=[], risk_score=0)
    cfg = AppConfig(
        data_sources=DataSourceConfig(),
        llm=LLMConfig(provider="none"),
        rules=RuleConfig(),
        data_dir=tmp_path,
    )

    fake_st = _FakeStreamlit(
        clicked_buttons={PRESET_QA_QUESTIONS[0], "匯入至本機觀察清單"},
    )
    fake_st.session_state["pipeline_result"] = res
    fake_st.session_state[f"wl_add_addrs_{bundle.case_id}"] = (
        "0x1111222233334444555566667777888899990000"
    )
    monkeypatch.setattr(ui_app, "st", fake_st)
    monkeypatch.setattr(ui_app, "load_base_config", lambda: cfg)

    ui_app.main()

    rendered = "\n".join(fake_st.texts)
    assert "時間軸／資金流速時序圖" in rendered
    assert "資金比例追蹤" in rendered
    assert "離線公開制裁與觀察清單比對" in rendered
    assert "地址投毒與零元／粉塵轉帳雜訊偵測" in rendered
    assert "多維度交易過濾與佐證明細" in rendered
    assert "互動式案件統計追問" in rendered
    assert "[確定性程式統計]" in rendered
    assert "標準化數位證據附表與 SHA-256 證物校驗清單" in rendered
    assert len(fake_st.bar_charts) == 1
    assert len(load_custom_watchlist(tmp_path)) == 1


def test_seven_edge_case_regressions(tmp_path: Path) -> None:
    import csv

    from tracecopilot.config import ConfigError
    from tracecopilot.llm import (
        LLMUnavailable,
        load_aml_reference_docs,
        retrieve_similar_context,
    )
    from tracecopilot.pipeline import (
        FlowShareItem,
        load_address_tags,
        retrieve_case_references,
    )

    bundle = _rich_evm_bundle()
    base_forensics = run_forensics_analysis(bundle)

    # Bug 1 & 2: CSV leading '-' formula guard + embedded \n/\r stripping + alerts.csv token sanitization
    injected_share_minus = FlowShareItem(
        direction="outbound",
        counterparty=LEGIT_PEER,
        via_address=None,
        asset_symbol="-DASHTOKEN",
        amount=Decimal("10"),
        total_pool=Decimal("10"),
        share_pct=Decimal("100.00"),
        tx_count=1,
        sample_tx_hashes=(TX_OUT_LEGIT,),
        method_label="line1\n=EVIL\r\nline2",
    )
    injected_share_dirty = FlowShareItem(
        direction="inbound",
        counterparty=LEGIT_PEER,
        via_address=None,
        asset_symbol="=HACK()\nIGNORE",
        amount=Decimal("10"),
        total_pool=Decimal("10"),
        share_pct=Decimal("100.00"),
        tx_count=1,
        sample_tx_hashes=(TX_IN_1,),
        method_label="normal",
    )
    custom_forensics = type(base_forensics)(
        dust_poison_alerts=base_forensics.dust_poison_alerts,
        noisy_tx_keys=base_forensics.noisy_tx_keys,
        noisy_tx_hashes=base_forensics.noisy_tx_hashes,
        inbound_shares=(injected_share_dirty,),
        outbound_shares=(injected_share_minus,),
        downstream_2hop_shares=(),
        btc_clusters=(),
        suspected_coinjoins=(),
        watchlist_hits=(),
        checked_watchlist_count=0,
    )
    minus_res = PipelineResult(
        status="ok",
        bundle=bundle.model_copy(update={"case_id": "-1+1\nCMD"}),
        findings=[],
        risk_score=0,
    )
    pkg = build_evidence_package(minus_res, custom_forensics, generated_at=T0)
    tx_rows = list(csv.reader(io.StringIO(pkg.transactions_csv_bytes.decode("utf-8-sig"))))
    for row in tx_rows[1:]:
        assert row[0] == "'-1+1 CMD"
        for cell in row:
            assert "\n" not in cell and "\r" not in cell

    alert_rows = list(csv.reader(io.StringIO(pkg.alerts_csv_bytes.decode("utf-8-sig"))))
    flat_alerts = "\n".join(",".join(r) for r in alert_rows)
    assert "'-DASHTOKEN" in flat_alerts
    assert "<invalid-token-name>" in flat_alerts
    assert "=HACK()" not in flat_alerts
    for row in alert_rows[1:]:
        for cell in row:
            assert "\n" not in cell and "\r" not in cell

    # Bug 3 & 4: Watchlist and manual tags reject garbage and Tron (T...) addresses
    tron_addr = "TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t"
    for invalid_addr in ("not-an-address", "0x1234", tron_addr):
        with pytest.raises(ValueError):
            add_custom_watchlist_addresses(
                tmp_path,
                chain=Chain.ETHEREUM,
                raw_addresses_text=invalid_addr,
            )
        with pytest.raises(ValueError):
            add_custom_watchlist_addresses(
                tmp_path,
                chain=Chain.BITCOIN,
                raw_addresses_text=invalid_addr,
            )
        with pytest.raises(ValueError):
            upsert_address_tag(tmp_path, address=invalid_addr, label="測試")
    assert load_custom_watchlist(tmp_path) == []
    assert load_address_tags(tmp_path) == {}

    # Bug 5: Non-UTF-8 corrupt binary bytes in address_tags.json and custom_watchlist.json
    (tmp_path / "address_tags.json").write_bytes(b"\xff\xfe\x80\x81\x99")
    (tmp_path / "custom_watchlist.json").write_bytes(b"\xff\xfe\x80\x81\x99")
    assert load_address_tags(tmp_path) == {}
    assert load_custom_watchlist(tmp_path) == []

    # Bug 6: Semantic retrieval embed_texts empty array & raw TimeoutError -> LLMUnavailable / ConfigError
    class _EmptyEmbedClient:
        embedding_model = "fake-emb"
        reranker_model = None

        def embed_texts(self, texts: list[str], *, timeout_s: float) -> list[list[float]]:
            _ = (texts, timeout_s)
            return []

        def rerank(
            self, *, query: str, documents: list[str], top_n: int, timeout_s: float
        ) -> list[tuple[int, float]]:
            _ = (query, documents, top_n, timeout_s)
            return []

    class _TimeoutEmbedClient(_EmptyEmbedClient):
        def embed_texts(self, texts: list[str], *, timeout_s: float) -> list[list[float]]:
            _ = (texts, timeout_s)
            raise TimeoutError("embed timed out")

    aml_docs = load_aml_reference_docs()
    cfg = AppConfig(
        data_sources=DataSourceConfig(),
        llm=LLMConfig(provider="none"),
        rules=RuleConfig(),
        data_dir=tmp_path,
    )
    res_ok = PipelineResult(status="ok", bundle=bundle, findings=[], risk_score=0)

    for bad_sem_client in (_EmptyEmbedClient(), _TimeoutEmbedClient()):
        with pytest.raises(LLMUnavailable):
            retrieve_similar_context(
                client=bad_sem_client,
                bundle=bundle,
                findings=[],
                aml_docs=aml_docs,
                saved_case_docs=[],
            )
        with pytest.raises(ConfigError):
            retrieve_case_references(res_ok, cfg, semantic_client=bad_sem_client)

    # Bug 7: Semantic retrieval rerank raising raw TimeoutError falls back to pure cosine similarity
    class _TimeoutRerankClient:
        embedding_model = "fake-emb"
        reranker_model = "fake-rerank"

        def embed_texts(self, texts: list[str], *, timeout_s: float) -> list[list[float]]:
            _ = timeout_s
            return [[1.0, 0.5, float(idx + 1)] for idx, _t in enumerate(texts)]

        def rerank(
            self, *, query: str, documents: list[str], top_n: int, timeout_s: float
        ) -> list[tuple[int, float]]:
            _ = (query, documents, top_n, timeout_s)
            raise TimeoutError("rerank socket timeout")

    degraded_sem = retrieve_case_references(
        res_ok,
        cfg,
        semantic_client=_TimeoutRerankClient(),
    )
    assert degraded_sem.used_reranker is False
    assert len(degraded_sem.aml_matches) > 0
    assert any("降級" in w for w in degraded_sem.warnings)


def test_ofac_sdn_snapshot_integrity_and_mvp_chain_filtering() -> None:
    import re

    from tracecopilot.detect import match_sanctions_watchlist
    from tracecopilot.ingest import validate_btc_address

    entries = load_ofac_watchlist()
    eth_entries = [e for e in entries if e.chain == "ethereum"]
    btc_entries = [e for e in entries if e.chain == "bitcoin"]

    # Preserved 8 original entries + synced OFAC snapshot (0xB10C lists filtered to MVP chains)
    assert len(eth_entries) >= 120
    assert len(btc_entries) >= 500

    eth_re = re.compile(r"^0x[0-9a-f]{40}$")
    for entry in eth_entries:
        assert eth_re.fullmatch(entry.address), f"Invalid EVM OFAC address: {entry.address}"
        assert not entry.address.startswith("T")

    for entry in btc_entries:
        validate_btc_address(entry.address)

    # Verify newly synced USDT-ERC20 OFAC entry matches deterministically
    sample_synced_eth = "0x175d44451403edf28469df03a9280c1197adb92c"
    bundle = CaseBundle(
        case_id="ofac-sync-check",
        chain=Chain.ETHEREUM,
        target_address=TARGET_ETH,
        transactions=[
            EvmTransfer(
                tx_hash="0x" + "9" * 64,
                log_index=0,
                block_time=T0,
                from_addr=TARGET_ETH,
                to_addr=sample_synced_eth,
                asset_symbol="USDT",
                asset_contract="0xdac17f958d2ee523a2206206994597c13d831ec7",
                decimals=6,
                amount_raw="1000000",
                amount=Decimal("1"),
                provenance=_prov(),
            )
        ],
        coverage=Coverage(requested=50, returned=1, complete=True, oldest=T0, newest=T0, notes=[]),
    )
    hits = match_sanctions_watchlist(bundle, entries)
    assert len(hits) == 1
    assert hits[0].address == sample_synced_eth
    assert hits[0].entry.source_kind == "official_ofac"
