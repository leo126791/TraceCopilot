"""Unit and self-verification tests for Gas-Fee Seeding detection, flow-motivation
guides, and the three built-in Ground-Truth Benchmark Walkthrough Cases.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from decimal import Decimal
from pathlib import Path
from types import SimpleNamespace

import pytest

from tests.unit.test_ui import _FakeStreamlit
from tracecopilot.config import AppConfig, DataSourceConfig, LLMConfig, load_rule_config
from tracecopilot.detect import (
    ForensicsThresholds,
    detect_gas_fee_seeding,
    run_forensics_analysis,
)
from tracecopilot.domain import CaseBundle, Chain, Coverage, EvmTransfer, Provenance
from tracecopilot.pipeline import (
    BENCHMARK_CASES,
    build_evidence_package,
    load_benchmark_case,
    merge_demo_and_user_tags,
)
from tracecopilot.ui import (
    app as ui_app,
)
from tracecopilot.ui import (
    build_flow_motivation_rows,
    build_gas_seeding_rows,
)

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_RULES = load_rule_config(REPO_ROOT / "config" / "rules.toml")
T0 = datetime(2026, 11, 20, 9, 0, 0, tzinfo=UTC)


def _app_cfg(tmp_path: Path) -> AppConfig:
    return AppConfig(
        data_sources=DataSourceConfig(),
        llm=LLMConfig(provider="none"),
        rules=DEFAULT_RULES,
        data_dir=tmp_path,
    )


def test_all_three_builtin_benchmark_cases_pass_100_percent_ground_truth_checks(
    tmp_path: Path,
) -> None:
    cfg = _app_cfg(tmp_path)
    assert [c.key for c in BENCHMARK_CASES] == [
        "pig_butchering_usdt",
        "nurtured_mule_taint",
        "ronin_bridge_onset",
    ]

    for spec in BENCHMARK_CASES:
        loaded = load_benchmark_case(spec.key, cfg, skip_pdf=True)
        assert loaded.all_checks_passed is True, (
            f"Benchmark {spec.key} failed self-verification: {loaded.verification_rows}"
        )
        assert loaded.result.bundle is not None
        assert loaded.result.grounding is not None
        assert loaded.result.grounding.all_verified is True
        assert loaded.result.graph_html_path is not None
        assert Path(loaded.result.graph_html_path).is_file()

        # Verify zero accusatory words across narrative, walkthrough, and explanation
        combined_text = " ".join(
            [
                spec.display_title,
                spec.data_origin_notice,
                spec.narrative_zh,
                *(s.why_it_moves for s in spec.walkthrough_steps),
                loaded.result.explanation.case_summary_zh if loaded.result.explanation else "",
            ]
        )
        for forbidden in ("洗錢者", "犯罪者", "確認洗錢", "受污染人頭戶"):
            assert forbidden not in combined_text

    with pytest.raises(KeyError):
        load_benchmark_case("nonexistent_case", cfg, skip_pdf=True)


def test_gas_fee_seeding_boundaries_and_evidence_pack_export() -> None:
    prov = Provenance(source_api="etherscan_v2:txlist", fetched_at=T0, raw_ref="sha256:gas")
    gas_station = "0x" + "f" * 40
    burner = "0x" + "1" * 40
    dest = "0x" + "2" * 40

    seed_tx = EvmTransfer(
        tx_hash="0x" + "a" * 64,
        log_index=None,
        block_time=T0,
        from_addr=gas_station,
        to_addr=burner,
        asset_symbol="ETH",
        asset_contract=None,
        decimals=18,
        amount_raw="20000000000000000",
        amount=Decimal("0.02"),
        provenance=prov,
    )
    usdt_out = EvmTransfer(
        tx_hash="0x" + "b" * 64,
        log_index=0,
        block_time=T0 + timedelta(minutes=4),
        from_addr=burner,
        to_addr=dest,
        asset_symbol="USDT",
        asset_contract="0xdac17f958d2ee523a2206206994597c13d831ec7",
        decimals=6,
        amount_raw="5000000000",
        amount=Decimal("5000"),
        provenance=prov,
    )
    bundle = CaseBundle(
        case_id="case-gas-seed",
        chain=Chain.ETHEREUM,
        target_address=burner,
        transactions=[usdt_out, seed_tx],
        coverage=Coverage(requested=50, returned=2, complete=True, oldest=T0, newest=T0, notes=[]),
    )

    forensics = run_forensics_analysis(bundle)
    assert len(forensics.gas_seeding_alerts) == 1
    alert = forensics.gas_seeding_alerts[0]
    assert alert.gas_provider == gas_station
    assert alert.funded_wallet == burner
    assert alert.delay_seconds == 240
    assert "TRX" in alert.summary_zh

    rows = build_gas_seeding_rows(forensics.gas_seeding_alerts)
    assert rows[0]["打入礦工費"] == "0.02 ETH"
    assert rows[0]["後續轉出代幣總額"] == "5000 USDT"

    # Boundary MISS: native transfer > max_eth_seed_amount (e.g. 5 ETH investment, not tiny gas seed)
    large_eth = seed_tx.model_copy(update={"amount": Decimal("5")})
    miss_bundle = bundle.model_copy(update={"transactions": [usdt_out, large_eth]})
    assert detect_gas_fee_seeding(miss_bundle, ForensicsThresholds()) == ()

    # Boundary MISS: token outbound occurred BEFORE gas arrived
    early_out = usdt_out.model_copy(update={"block_time": T0 - timedelta(minutes=5)})
    reverse_bundle = bundle.model_copy(update={"transactions": [early_out, seed_tx]})
    assert detect_gas_fee_seeding(reverse_bundle, ForensicsThresholds()) == ()


def test_ui_one_click_benchmark_loader_renders_walkthrough_and_motivation_guide(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    cfg = _app_cfg(tmp_path)
    monkeypatch.setattr(ui_app, "load_base_config", lambda: cfg)

    fake_st = _FakeStreamlit(clicked_buttons={"載入標竿驗證案例"})
    monkeypatch.setattr(ui_app, "st", fake_st)
    monkeypatch.setattr(ui_app, "components", SimpleNamespace(html=lambda *_a, **_k: None))

    ui_app.main()

    assert any("系統自我檢核全數通過" in s for s in fake_st.successes)
    full_text = "\n".join(fake_st.texts)
    assert "鏈上金流成因解讀（為什麼資金會這樣移動？）" in full_text
    assert "疑似手續費母錢包打氣（Gas-Fee Seeding 啟發式偵測）" in full_text

    # Verify demo role tags are merged in-memory without writing to data/address_tags.json
    assert not (tmp_path / "address_tags.json").exists()
    bench_res = fake_st.session_state["pipeline_result"]
    forensics = run_forensics_analysis(bench_res.bundle)
    mot_rows = build_flow_motivation_rows(bench_res.findings, forensics)
    assert len(mot_rows) >= 5
    pkg = build_evidence_package(bench_res, forensics)
    assert "gas_fee_seeding" in pkg.alerts_csv_bytes.decode("utf-8-sig")

    merged = merge_demo_and_user_tags(None, BENCHMARK_CASES[0].demo_tags)
    assert any("Gas Station" in t.label for t in merged.values())
