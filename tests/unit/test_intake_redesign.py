"""Unit tests for the redesigned 4-input + 1-expander forensic intake form."""

from __future__ import annotations

import zipfile
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from pathlib import Path
from typing import Any

import pytest

from tracecopilot.config import AppConfig, DataSourceConfig, LLMConfig, RuleConfig
from tracecopilot.domain import (
    CaseBundle,
    Chain,
    Coverage,
    EvmTransfer,
    PipelineResult,
    Provenance,
)
from tracecopilot.pipeline import (
    analyze_case_forensics,
    build_evidence_package,
    run_investigation,
)
from tracecopilot.report import render_report_html
from tracecopilot.ui import (
    TRACKED_ASSET_OPTIONS,
    build_intake_notes,
    evaluate_anchor_tx,
    filter_case_transactions,
    parse_intake_notes,
    sanitize_case_note,
    validate_optional_tx_hash,
)
from tracecopilot.ui import app as ui_app

REPO_ROOT = Path(__file__).resolve().parents[2]
UI_DIR = REPO_ROOT / "tracecopilot" / "ui"

T0 = datetime(2026, 11, 14, 12, 0, 0, tzinfo=UTC)
T1 = T0 + timedelta(hours=1)
T2 = T0 + timedelta(hours=2)
TARGET_ETH = "0x" + "1" * 40
PEER_ETH = "0x" + "2" * 40
TX_0 = "0x" + "a" * 64
TX_1 = "0x" + "b" * 64
TX_2 = "0x" + "c" * 64
TX_MISSING = "0x" + "d" * 64
BTC_ADDR = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"


def _prov() -> Provenance:
    return Provenance(
        source_api="etherscan_v2:tokentx", fetched_at=T0, raw_ref="sha256:intake-test"
    )


def _sample_bundle(notes: list[str] | None = None) -> CaseBundle:
    return CaseBundle(
        case_id="case-intake-001",
        chain=Chain.ETHEREUM,
        target_address=TARGET_ETH,
        transactions=[
            EvmTransfer(
                tx_hash=TX_0,
                log_index=0,
                block_time=T0,
                from_addr=PEER_ETH,
                to_addr=TARGET_ETH,
                asset_symbol="USDT",
                asset_contract="0xdac17f958d2ee523a2206206994597c13d831ec7",
                decimals=6,
                amount_raw="1000000",
                amount=Decimal("1"),
                provenance=_prov(),
            ),
            EvmTransfer(
                tx_hash=TX_1,
                log_index=0,
                block_time=T1,
                from_addr=TARGET_ETH,
                to_addr=PEER_ETH,
                asset_symbol="USDT",
                asset_contract="0xdac17f958d2ee523a2206206994597c13d831ec7",
                decimals=6,
                amount_raw="5000000",
                amount=Decimal("5"),
                provenance=_prov(),
            ),
            EvmTransfer(
                tx_hash=TX_2,
                log_index=0,
                block_time=T2,
                from_addr=TARGET_ETH,
                to_addr=PEER_ETH,
                asset_symbol="ETH",
                asset_contract=None,
                decimals=18,
                amount_raw="2000000000000000000",
                amount=Decimal("2"),
                provenance=_prov(),
            ),
        ],
        coverage=Coverage(
            requested=50,
            returned=3,
            complete=True,
            oldest=T0,
            newest=T2,
            notes=notes if notes is not None else [],
        ),
    )


def test_validate_optional_tx_hash_evm_and_btc() -> None:
    assert validate_optional_tx_hash("", Chain.ETHEREUM) == ""
    assert validate_optional_tx_hash("   ", Chain.BITCOIN) == ""

    # EVM accepts 0x + 64 hex and normalizes to lowercase
    assert validate_optional_tx_hash("0x" + "AB" * 32, Chain.ETHEREUM) == "0x" + "ab" * 32
    # EVM also accepts bare 64 hex and adds 0x
    assert validate_optional_tx_hash("AB" * 32, Chain.ETHEREUM) == "0x" + "ab" * 32

    # BTC accepts 64 hex (lowercase normalized) and rejects 0x prefix
    assert validate_optional_tx_hash("CD" * 32, Chain.BITCOIN) == "cd" * 32
    with pytest.raises(ValueError, match="起始交易雜湊值格式無效"):
        validate_optional_tx_hash("0x" + "cd" * 32, Chain.BITCOIN)

    # Invalid length or characters raise ValueError
    with pytest.raises(ValueError, match="起始交易雜湊值格式無效"):
        validate_optional_tx_hash("0x1234", Chain.ETHEREUM)
    with pytest.raises(ValueError, match="起始交易雜湊值格式無效"):
        validate_optional_tx_hash("0x" + "z" * 64, Chain.ETHEREUM)


def test_intake_notes_roundtrip_and_sanitization() -> None:
    raw_note = "165-2026-0001\r\n被害人匯出\x00紀錄"
    clean = sanitize_case_note(raw_note)
    assert "\n" not in clean
    assert "\r" not in clean
    assert "\x00" not in clean

    notes = build_intake_notes(
        case_note=raw_note,
        anchor_tx_hash=TX_1,
        tracked_asset="USDT",
    )
    meta = parse_intake_notes(notes)
    assert meta.case_note == "165-2026-0001 被害人匯出 紀錄"
    assert meta.anchor_tx_hash == TX_1
    assert meta.tracked_asset == "USDT"

    # Default asset ("ALL") should not emit tracked_asset note
    default_notes = build_intake_notes(
        case_note="",
        anchor_tx_hash="",
        tracked_asset="ALL",
    )
    assert default_notes == []
    assert "ALL" in TRACKED_ASSET_OPTIONS.values()


def test_evaluate_anchor_tx_and_after_utc_filter() -> None:
    bundle = _sample_bundle()

    assert evaluate_anchor_tx(bundle, "") is None

    found = evaluate_anchor_tx(bundle, TX_1)
    assert found is not None
    assert found.anchor_tx_hash == TX_1
    assert found.found is True
    assert found.anchor_time_utc == T1
    assert found.post_anchor_tx_count == 2
    assert "USDT" in found.amount_summary

    missing = evaluate_anchor_tx(bundle, TX_MISSING)
    assert missing is not None
    assert missing.anchor_tx_hash == TX_MISSING
    assert missing.found is False
    assert missing.anchor_time_utc is None

    # Filtering with after_utc=T1 excludes TX_0 (at T0), keeps TX_1 and TX_2
    filtered = filter_case_transactions(bundle, after_utc=T1)
    assert [tx.tx_hash for tx in filtered] == [TX_1, TX_2]

    # Combined with selected_assets=["USDT"], keeps only TX_1
    filtered_usdt = filter_case_transactions(bundle, selected_assets=["USDT"], after_utc=T1)
    assert [tx.tx_hash for tx in filtered_usdt] == [TX_1]


def test_resolve_effective_chain_auto_infers_btc_and_evm_native_assets() -> None:
    # BTC address auto-switches to BITCOIN even if default chain is ETHEREUM
    chain, evm_id = ui_app._resolve_effective_chain(
        selected_chain=Chain.ETHEREUM,
        address=BTC_ADDR,
        tracked_asset="ALL",
        evm_chain_id=1,
    )
    assert chain is Chain.BITCOIN
    assert evm_id == 1

    # Selecting BTC asset switches to BITCOIN
    chain, evm_id = ui_app._resolve_effective_chain(
        selected_chain=Chain.ETHEREUM,
        address="",
        tracked_asset="BTC (sat)",
        evm_chain_id=1,
    )
    assert chain is Chain.BITCOIN

    # Selecting POL on Ethereum mainnet switches EVM chain to Polygon (137)
    chain, evm_id = ui_app._resolve_effective_chain(
        selected_chain=Chain.ETHEREUM,
        address=TARGET_ETH,
        tracked_asset="POL",
        evm_chain_id=1,
    )
    assert chain is Chain.ETHEREUM
    assert evm_id == 137

    # Selecting BNB on Ethereum mainnet switches EVM chain to BNB Smart Chain (56)
    chain, evm_id = ui_app._resolve_effective_chain(
        selected_chain=Chain.ETHEREUM,
        address=TARGET_ETH,
        tracked_asset="BNB",
        evm_chain_id=1,
    )
    assert chain is Chain.ETHEREUM
    assert evm_id == 56


def test_end_to_end_intake_metadata_in_pipeline_report_and_evidence_pack(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    bundle = _sample_bundle()

    def _fake_ingest_address(*args: Any, **kwargs: Any) -> CaseBundle:
        return bundle.model_copy(deep=True)

    monkeypatch.setattr("tracecopilot.pipeline.runner.ingest_address", _fake_ingest_address)

    cfg = AppConfig(
        data_sources=DataSourceConfig(etherscan_api_key="dummy-key"),
        llm=LLMConfig(provider="none"),
        rules=RuleConfig(),
        data_dir=tmp_path,
    )
    xss_note = "165-2026-0088 <script>alert(1)</script>\n第二行"
    intake_notes = build_intake_notes(
        case_note=xss_note,
        anchor_tx_hash=TX_1,
        tracked_asset="USDT",
    )

    result: PipelineResult = run_investigation(
        Chain.ETHEREUM,
        TARGET_ETH,
        cfg,
        limit=50,
        llm_client=None,
        pdf_exporter=None,
        persist_case=True,
        intake_notes=intake_notes,
    )

    assert result.bundle is not None
    assert result.risk_score is not None
    parsed = parse_intake_notes(result.bundle.coverage.notes)
    assert parsed.anchor_tx_hash == TX_1
    assert parsed.tracked_asset == "USDT"
    assert "165-2026-0088" in parsed.case_note
    assert "\n" not in parsed.case_note

    # STR Draft HTML escapes XSS payloads and renders intake metadata rows
    html = render_report_html(
        bundle=result.bundle,
        findings=result.findings,
        risk_score=result.risk_score,
        explanation=result.explanation,
        grounding=result.grounding,
    )
    assert "報案案號／案件備註" in html
    assert "重點追蹤幣種" in html
    assert "起始交易雜湊值" in html
    assert "165-2026-0088" in html
    assert "<script>alert(1)</script>" not in html
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html
    assert TX_1 in html

    # Evidence pack manifest includes intake metadata safely
    forensics = analyze_case_forensics(result.bundle)
    pkg = build_evidence_package(result, forensics)
    zip_path = tmp_path / "evidence.zip"
    zip_path.write_bytes(pkg.zip_bytes)
    with zipfile.ZipFile(zip_path, "r") as zf:
        manifest = zf.read(pkg.manifest_txt_name).decode("utf-8")
    assert "報案案號／案件備註" in manifest
    assert "165-2026-0088" in manifest
    assert f"起始交易雜湊值         : {TX_1}" in manifest
    assert "重點追蹤幣種           : USDT" in manifest


def test_ui_main_renders_exactly_four_primary_inputs_and_one_advanced_expander(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    from tests.unit.test_ui import _FakeStreamlit

    fake_st = _FakeStreamlit(address_input=TARGET_ETH)
    recorded_expanders: list[str] = []
    orig_expander = fake_st.expander

    def _recording_expander(label: str, **kwargs: Any) -> Any:
        recorded_expanders.append(label)
        return orig_expander(label, **kwargs)

    monkeypatch.setattr(fake_st, "expander", _recording_expander)
    monkeypatch.setattr(ui_app, "st", fake_st)
    cfg = AppConfig(
        data_sources=DataSourceConfig(),
        llm=LLMConfig(provider="none"),
        rules=RuleConfig(),
        data_dir=tmp_path,
    )
    monkeypatch.setattr(ui_app, "load_base_config", lambda: cfg)

    ui_app.main()

    text_labels = [label for label, _kwargs in fake_st.text_inputs]
    select_labels = [label for label, _options in fake_st.selectboxes]

    assert "涉案錢包地址" in text_labels
    assert "起始交易雜湊值" in text_labels
    assert "報案案號／案件備註" in text_labels
    assert "追蹤幣種" in select_labels
    assert "深入追蹤與過濾門檻" in recorded_expanders
    all_texts = "\n".join(fake_st.texts)
    assert "零元交易" in all_texts


def test_fetch_all_pagination_and_automatic_zero_value_removal(tmp_path: Path) -> None:
    import responses
    from pydantic import SecretStr

    from tracecopilot.domain import BtcTransaction
    from tracecopilot.ingest import BlockstreamClient, EtherscanClient
    from tracecopilot.ui import build_transactions_rows

    eth_url = "https://api.etherscan.io/v2/api"
    btc_url = "https://blockstream.info/api"
    ds_cfg = DataSourceConfig(
        etherscan_api_key=SecretStr("dummy-key"),
        etherscan_rps=100.0,
        blockstream_rps=100.0,
    )

    with responses.RequestsMock() as rsps:
        # Etherscan fetch_all=True requests offset=1000 and strips zero-value rows during pagination
        rsps.add(
            responses.GET,
            eth_url,
            match=[
                responses.matchers.query_param_matcher(
                    {"action": "txlist", "page": "1", "offset": "1000"}, strict_match=False
                )
            ],
            json={
                "status": "1",
                "message": "OK",
                "result": [
                    {
                        "hash": TX_0,
                        "from": TARGET_ETH,
                        "to": PEER_ETH,
                        "value": "0",
                        "timeStamp": "1763121600",
                    },
                    {
                        "hash": TX_1,
                        "from": TARGET_ETH,
                        "to": PEER_ETH,
                        "value": "2000000000000000000",
                        "timeStamp": "1763121660",
                    },
                ],
            },
        )
        rsps.add(
            responses.GET,
            eth_url,
            match=[
                responses.matchers.query_param_matcher(
                    {"action": "tokentx", "page": "1", "offset": "1000"}, strict_match=False
                )
            ],
            json={"status": "0", "message": "No transactions found", "result": []},
        )

        eth_client = EtherscanClient(ds_cfg, data_dir=tmp_path, retry_wait_s=0.0)
        eth_bundle = eth_client.fetch_case(TARGET_ETH, fetch_all=True)
        assert eth_bundle.coverage.complete is True
        assert eth_bundle.coverage.returned == 1
        assert eth_bundle.coverage.requested == 1
        assert any("fetch_all=true" in n for n in eth_bundle.coverage.notes)
        assert any("zero-value" in n for n in eth_bundle.coverage.notes)

        # Blockstream fetch_all=True strips 0-sat total transactions and achieves complete=True
        rsps.add(
            responses.GET,
            f"{btc_url}/address/{BTC_ADDR}/txs",
            json=[
                {
                    "txid": "1" * 64,
                    "status": {"confirmed": True, "block_time": 1763121600},
                    "vin": [{"prevout": {"scriptpubkey_address": BTC_ADDR, "value": 1000}}],
                    "vout": [{"value": 0}],  # Pure 0-sat transaction -> auto-removed
                },
                {
                    "txid": "2" * 64,
                    "status": {"confirmed": True, "block_time": 1763121660},
                    "vin": [{"prevout": {"scriptpubkey_address": BTC_ADDR, "value": 50000}}],
                    "vout": [
                        {
                            "scriptpubkey_address": "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa",
                            "value": 49000,
                        },
                        {"value": 0},  # 0-sat OP_RETURN leg alongside positive output
                    ],
                },
            ],
        )
        btc_client = BlockstreamClient(ds_cfg, data_dir=tmp_path, retry_wait_s=0.0)
        btc_bundle = btc_client.fetch_case(BTC_ADDR, fetch_all=True)
        assert btc_bundle.coverage.complete is True
        assert btc_bundle.coverage.returned == 1
        assert btc_bundle.coverage.requested == 1
        assert any("zero-value" in n for n in btc_bundle.coverage.notes)

    # UI table strips 0-sat OP_RETURN leg from displayed output summary when positive output exists
    tx_rows = build_transactions_rows(btc_bundle)
    assert len(tx_rows) == 1
    assert "(0 sat)" not in tx_rows[0]["去向（To / Outputs）"]
    assert "49000 sat" in tx_rows[0]["去向（To / Outputs）"]

    # filter_case_transactions(..., hide_zero_value=True) drops legacy saved 0-amount transfers
    bundle_with_zero = _sample_bundle()
    zero_tx = EvmTransfer(
        tx_hash="0x" + "f" * 64,
        log_index=0,
        block_time=T0,
        from_addr=TARGET_ETH,
        to_addr=PEER_ETH,
        asset_symbol="USDT",
        asset_contract="0xdac17f958d2ee523a2206206994597c13d831ec7",
        decimals=6,
        amount_raw="0",
        amount=Decimal("0"),
        provenance=_prov(),
    )
    bundle_with_zero = bundle_with_zero.model_copy(
        update={"transactions": [zero_tx, *bundle_with_zero.transactions]}
    )
    kept = filter_case_transactions(bundle_with_zero, hide_zero_value=True)
    assert all(isinstance(t, (EvmTransfer, BtcTransaction)) for t in kept)
    assert len(kept) == 3


def test_ui_guardrails_no_unsafe_html_or_accusatory_terms() -> None:
    forbidden_terms = ("unsafe_allow_html", "洗錢者", "犯罪者", "確認洗錢")
    for py_file in sorted(UI_DIR.glob("*.py")):
        content = py_file.read_text(encoding="utf-8")
        for term in forbidden_terms:
            assert term not in content, f"Forbidden term {term!r} found in {py_file.name}"
