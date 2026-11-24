"""Unit tests for tracecopilot.ui view-models and Streamlit app presentation layer."""

from __future__ import annotations

from datetime import UTC, datetime
from decimal import Decimal
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from tracecopilot.config import AppConfig, ConfigError, DataSourceConfig, LLMConfig, RuleConfig
from tracecopilot.domain import (
    BtcLeg,
    BtcTransaction,
    CaseBundle,
    Chain,
    Coverage,
    EvidenceCheck,
    EvidenceRef,
    EvmTransfer,
    Finding,
    GroundingReport,
    LLMExplanation,
    PipelineResult,
    Provenance,
    RedFlag,
    RedFlagGrounding,
)
from tracecopilot.pipeline import save_case_result
from tracecopilot.report import FIXED_FOOTER_DISCLAIMER
from tracecopilot.ui import (
    COLOR_PREVIOUS_TARGET,
    build_address_summary_rows,
    build_findings_rows,
    build_graph_legend_items,
    build_llm_display_sections,
    build_node_details_map,
    build_transactions_rows,
    build_ui_env,
    format_coverage_summary,
    inject_graph_node_inspector,
)
from tracecopilot.ui import (
    app as ui_app,
)

REPO_ROOT = Path(__file__).resolve().parents[2]
UI_DIR = REPO_ROOT / "tracecopilot" / "ui"

T0 = datetime(2026, 11, 14, 12, 0, 0, tzinfo=UTC)
TARGET_ETH = "0x" + "1" * 40
PEER_ETH = "0x" + "2" * 40
TX_1 = "0x" + "a" * 64
TX_FAKE = "0x" + "f" * 64
BTC_TARGET = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"


def _prov(api: str = "etherscan_v2:tokentx") -> Provenance:
    return Provenance(source_api=api, fetched_at=T0, raw_ref="sha256:ui-fixture")


def _sample_evm_result(
    *,
    complete: bool = True,
    with_grounding: bool = True,
    graph_path: Path | None = None,
    pdf_path: Path | None = None,
) -> PipelineResult:
    bundle = CaseBundle(
        case_id="case-ui-eth-001",
        chain=Chain.ETHEREUM,
        target_address=TARGET_ETH,
        transactions=[
            EvmTransfer(
                tx_hash=TX_1,
                log_index=0,
                block_time=T0,
                from_addr=TARGET_ETH,
                to_addr=PEER_ETH,
                asset_symbol="USDT",
                asset_contract="0xdac17f958d2ee523a2206206994597c13d831ec7",
                decimals=6,
                amount_raw="2500000",
                amount=Decimal("2.5"),
                provenance=_prov(),
            )
        ],
        coverage=Coverage(
            requested=50,
            returned=1,
            complete=complete,
            oldest=T0,
            newest=T0,
            notes=["truncated at limit"] if not complete else [],
        ),
    )
    finding = Finding(
        pattern="smurfing",
        tx_hashes=[TX_1],
        addresses=[TARGET_ETH, PEER_ETH],
        params={"tx_count": 4, "total_amount": "100"},
        score_contribution=30,
        rule_version="0.1.0",
        provisional=True,
    )
    ev_ok = EvidenceRef(tx_hash=TX_1, log_index=0, amount="2.5")
    ev_bad = EvidenceRef(tx_hash=TX_FAKE, amount="999")
    explanation = LLMExplanation(
        case_summary_zh="未通過核對摘要_MUST_NOT_SHOW",
        red_flags=[
            RedFlag(pattern="smurfing", explanation_zh="已核對紅旗說明", evidence=[ev_ok]),
            RedFlag(
                pattern="peel_chain",
                explanation_zh="未核對紅旗_MUST_NOT_SHOW",
                evidence=[ev_bad],
            ),
        ],
    )
    grounding = (
        GroundingReport(
            case_id="case-ui-eth-001",
            summary_verdict="unsupported",
            summary_unreferenced_hashes=[TX_FAKE],
            red_flag_results=[
                RedFlagGrounding(
                    red_flag_index=0,
                    pattern="smurfing",
                    verdict="verified",
                    needs_human_review=False,
                    evidence_checks=[EvidenceCheck(evidence=ev_ok, verdict="verified")],
                ),
                RedFlagGrounding(
                    red_flag_index=1,
                    pattern="peel_chain",
                    verdict="unsupported",
                    needs_human_review=True,
                    evidence_checks=[
                        EvidenceCheck(
                            evidence=ev_bad,
                            verdict="unsupported",
                            reasons=["tx_hash_not_in_data"],
                        )
                    ],
                ),
            ],
            all_verified=False,
            review_items=[f"紅旗 #2 未通過證據核對：{TX_FAKE}"],
        )
        if with_grounding
        else None
    )
    return PipelineResult(
        status="degraded",
        warnings=["部分紅旗未通過證據核對，請人工複核。"],
        bundle=bundle,
        findings=[finding],
        risk_score=30,
        explanation=explanation,
        grounding=grounding,
        graph_html_path=str(graph_path) if graph_path is not None else None,
        report_pdf_path=str(pdf_path) if pdf_path is not None else None,
    )


class _DummyContext:
    def __enter__(self) -> _DummyContext:
        return self

    def __exit__(self, *_args: object) -> None:
        return None


class _FakeColumn:
    def __init__(self, metrics: list[tuple[str, Any]]) -> None:
        self._metrics = metrics

    def __enter__(self) -> _FakeColumn:
        return self

    def __exit__(self, *_args: object) -> None:
        return None

    def metric(self, label: str, value: Any) -> None:
        self._metrics.append((label, value))


class _FakeStreamlit:
    """Offline recording double for Streamlit UI calls (zero sockets, zero network)."""

    def __init__(
        self,
        *,
        chain_choice: str = "Ethereum",
        address_input: str = "",
        etherscan_key_input: str = "",
        llm_provider_choice: str = "none",
        llm_key_input: str = "",
        clicked_buttons: set[str] | None = None,
        selected_saved_file: str | None = None,
        selected_address_row: int | None = None,
    ) -> None:
        self.session_state: dict[str, Any] = {}
        self.sidebar = self
        self._chain_choice = chain_choice
        self._address_input = address_input
        self._etherscan_key_input = etherscan_key_input
        self._llm_provider_choice = llm_provider_choice
        self._llm_key_input = llm_key_input
        self._clicked = clicked_buttons or set()
        self._selected_saved = selected_saved_file
        self._selected_address_row = selected_address_row

        self.texts: list[str] = []
        self.codes: list[str] = []
        self.errors: list[str] = []
        self.warnings: list[str] = []
        self.infos: list[str] = []
        self.successes: list[str] = []
        self.captions: list[str] = []
        self.metrics: list[tuple[str, Any]] = []
        self.selectboxes: list[tuple[str, list[str]]] = []
        self.text_inputs: list[tuple[str, dict[str, Any]]] = []
        self.downloads: list[tuple[str, bytes, str]] = []
        self.dataframes: list[Any] = []
        self.bar_charts: list[Any] = []
        self.rerun_count = 0

    def __enter__(self) -> _FakeStreamlit:
        return self

    def __exit__(self, *_args: object) -> None:
        return None

    def set_page_config(self, **_kwargs: Any) -> None:
        return None

    def title(self, text: str) -> None:
        self.texts.append(text)

    def header(self, text: str) -> None:
        self.texts.append(text)

    def subheader(self, text: str) -> None:
        self.texts.append(text)

    def write(self, text: Any) -> None:
        self.texts.append(str(text))

    def code(self, text: str, **_kwargs: Any) -> None:
        self.codes.append(text)
        self.texts.append(text)

    def rerun(self) -> None:
        self.rerun_count += 1

    def dialog(self, _title: str, **_kwargs: Any) -> Any:
        def _decorator(fn: Any) -> Any:
            return fn

        return _decorator

    def caption(self, text: str) -> None:
        self.captions.append(text)
        self.texts.append(text)

    def error(self, text: str) -> None:
        self.errors.append(text)
        self.texts.append(text)

    def warning(self, text: str) -> None:
        self.warnings.append(text)
        self.texts.append(text)

    def info(self, text: str) -> None:
        self.infos.append(text)
        self.texts.append(text)

    def success(self, text: str) -> None:
        self.successes.append(text)
        self.texts.append(text)

    def divider(self) -> None:
        return None

    def spinner(self, _text: str) -> _DummyContext:
        return _DummyContext()

    def expander(self, _label: str, **_kwargs: Any) -> _DummyContext:
        return _DummyContext()

    def bar_chart(self, data: Any, **_kwargs: Any) -> None:
        self.bar_charts.append(data)

    def multiselect(self, _label: str, options: list[str], **kwargs: Any) -> list[str]:
        key = kwargs.get("key")
        if isinstance(key, str) and key in self.session_state:
            return list(self.session_state[key])
        default = kwargs.get("default")
        return list(default) if isinstance(default, list) else list(options)

    def checkbox(self, _label: str, **kwargs: Any) -> bool:
        key = kwargs.get("key")
        if isinstance(key, str) and key in self.session_state:
            return bool(self.session_state[key])
        return bool(kwargs.get("value", False))

    def text_area(self, _label: str, **kwargs: Any) -> str:
        key = kwargs.get("key")
        if isinstance(key, str) and key in self.session_state:
            return str(self.session_state[key])
        return str(kwargs.get("value", ""))

    def columns(self, spec: int | list[int | float]) -> list[_FakeColumn]:
        count = spec if isinstance(spec, int) else len(spec)
        return [_FakeColumn(self.metrics) for _ in range(count)]

    def tabs(self, labels: list[str]) -> list[_DummyContext]:
        return [_DummyContext() for _ in labels]

    def selectbox(self, label: str, options: list[str], **kwargs: Any) -> str:
        self.selectboxes.append((label, list(options)))
        key = kwargs.get("key")
        if "區塊鏈" in label:
            return self._chain_choice
        if "LLM" in label:
            if self._llm_provider_choice != "none":
                return self._llm_provider_choice
            if isinstance(key, str) and key in self.session_state:
                return str(self.session_state[key])
            return self._llm_provider_choice
        if isinstance(key, str) and key in self.session_state:
            return str(self.session_state[key])
        if self._selected_saved and self._selected_saved in options:
            return self._selected_saved
        return options[0]

    def text_input(self, label: str, **kwargs: Any) -> str:
        self.text_inputs.append((label, dict(kwargs)))
        key = kwargs.get("key")
        if "Etherscan" in label:
            if self._etherscan_key_input:
                return self._etherscan_key_input
            if isinstance(key, str) and key in self.session_state:
                return str(self.session_state[key])
            return ""
        if "LLM" in label:
            if self._llm_key_input:
                return self._llm_key_input
            if isinstance(key, str) and key in self.session_state:
                return str(self.session_state[key])
            return ""
        if isinstance(key, str) and key in self.session_state:
            return str(self.session_state[key])
        if "value" in kwargs:
            return str(kwargs["value"])
        return self._address_input

    def slider(self, _label: str, **_kwargs: Any) -> int:
        return int(_kwargs.get("value", 50))

    def button(self, label: str, **kwargs: Any) -> bool:
        if kwargs.get("disabled"):
            return False
        return label in self._clicked

    def dataframe(self, data: Any, **kwargs: Any) -> Any:
        self.dataframes.append(data)
        if kwargs.get("on_select") == "rerun":
            rows = [self._selected_address_row] if self._selected_address_row is not None else []
            return SimpleNamespace(selection=SimpleNamespace(rows=rows))
        return None

    def download_button(self, *, label: str, data: bytes, file_name: str, **_kwargs: Any) -> bool:
        self.downloads.append((label, data, file_name))
        return False


def test_ui_source_forbids_unsafe_allow_html_and_accusatory_terms() -> None:
    for py_file in UI_DIR.glob("*.py"):
        source = py_file.read_text(encoding="utf-8")
        assert "unsafe_allow_html" not in source, f"{py_file.name} must never use unsafe_allow_html"
        for forbidden in ("洗錢者", "犯罪者", "確認洗錢"):
            assert forbidden not in source


def test_viewmodels_strict_grounding_gate_and_btc_utc8_formatting() -> None:
    # 1. Mixed verified + unverified grounding
    mixed = _sample_evm_result(complete=False, with_grounding=True)
    llm_view = build_llm_display_sections(mixed)
    assert llm_view.verified_summary is None
    assert len(llm_view.verified_flags) == 1
    assert llm_view.verified_flags[0].explanation_zh == "已核對紅旗說明"
    assert len(llm_view.unverified_flags) == 1
    assert "MUST_NOT_SHOW" not in llm_view.unverified_flags[0].reasons_text
    assert llm_view.review_items

    # 2. Ungrounded LLM explanation (grounding=None) -> NEVER display any LLM text!
    ungrounded = _sample_evm_result(with_grounding=False)
    ungrounded_view = build_llm_display_sections(ungrounded)
    assert ungrounded_view.verified_summary is None
    assert ungrounded_view.verified_flags == ()
    assert "尚未通過證據核對" in ungrounded_view.status_text

    # 3. Rule-only mode (explanation=None)
    rule_only = PipelineResult(status="ok", warnings=[], findings=[], risk_score=0)
    rule_only_view = build_llm_display_sections(rule_only)
    assert "未使用 LLM 解釋" in rule_only_view.status_text
    assert rule_only_view.verified_flags == ()

    # 4. Findings, EVM transactions (UTC+8), and Coverage summary
    assert mixed.bundle is not None
    finding_rows = build_findings_rows(mixed.findings)
    assert len(finding_rows) == 1
    assert finding_rows[0]["態樣"] == "smurfing"
    assert finding_rows[0]["暫定閾值"] == "是（PROVISIONAL）"

    tx_rows = build_transactions_rows(mixed.bundle)
    assert len(tx_rows) == 1
    assert tx_rows[0]["時間（UTC+8）"] == "2026-11-14 20:00:00 UTC+8"
    assert tx_rows[0]["金額"] == "2.5 USDT"

    cov = format_coverage_summary(mixed.bundle)
    assert cov.complete is False
    assert "2026-11-14 20:00:00 UTC+8" in cov.time_range_taipei
    assert cov.notes == ("truncated at limit",)

    # 5. BTC UTXO transaction row formatting (unconfirmed + multi-leg)
    btc_bundle = CaseBundle(
        case_id="case-ui-btc",
        chain=Chain.BITCOIN,
        target_address=BTC_TARGET,
        transactions=[
            BtcTransaction(
                tx_hash="b" * 64,
                confirmed=False,
                block_time=None,
                inputs=[BtcLeg(index=0, address=BTC_TARGET, value_sat=100_000)],
                outputs=[BtcLeg(index=0, address=None, value_sat=99_000)],
                provenance=_prov("blockstream_esplora:address_txs"),
            )
        ],
        coverage=Coverage(
            requested=25, returned=1, complete=True, oldest=None, newest=None, notes=[]
        ),
    )
    btc_rows = build_transactions_rows(btc_bundle)
    assert len(btc_rows) == 1
    assert btc_rows[0]["時間（UTC+8）"] == "未確認（無區塊時間）"
    assert "99000 sat" in btc_rows[0]["金額"]


def test_app_main_loads_saved_case_embeds_pyvis_and_offers_pdf_download(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    graph_file = tmp_path / "graphs" / "case-ui-eth-001.html"
    graph_file.parent.mkdir(parents=True, exist_ok=True)
    graph_file.write_text("<html><body><div>pyvis-graph</div></body></html>", encoding="utf-8")

    pdf_file = tmp_path / "reports" / "case-ui-eth-001.pdf"
    pdf_file.parent.mkdir(parents=True, exist_ok=True)
    pdf_file.write_bytes(b"%PDF-1.7 stub")

    saved_res = _sample_evm_result(complete=False, graph_path=graph_file, pdf_path=pdf_file)
    save_case_result(saved_res, tmp_path)

    cfg = AppConfig(
        data_sources=DataSourceConfig(),
        llm=LLMConfig(provider="none"),
        rules=RuleConfig(),
        data_dir=tmp_path,
    )
    fake_st = _FakeStreamlit(
        clicked_buttons={"載入本機案件"},
        selected_saved_file="case-ui-eth-001.json",
    )
    embedded_html: list[str] = []
    fake_components = SimpleNamespace(
        html=lambda content, **_kw: embedded_html.append(str(content)),
    )

    monkeypatch.setattr(ui_app, "st", fake_st)
    monkeypatch.setattr(ui_app, "components", fake_components)
    monkeypatch.setattr(ui_app, "load_base_config", lambda: cfg)

    ui_app.main()

    # Chain selector only exposes MVP chains (Ethereum, Bitcoin — never Tron).
    chain_sb = next(opts for lbl, opts in fake_st.selectboxes if "區塊鏈" in lbl)
    assert chain_sb == ["Ethereum", "Bitcoin"]
    # Etherscan API key input must be password-masked.
    eth_input_kw = next(kw for lbl, kw in fake_st.text_inputs if "Etherscan" in lbl)
    assert eth_input_kw.get("type") == "password"
    all_output = "\n".join(fake_st.texts)
    assert "已核對紅旗說明" in all_output
    assert "MUST_NOT_SHOW" not in all_output
    assert "Powered by Etherscan" in all_output
    assert FIXED_FOOTER_DISCLAIMER in all_output
    assert len(embedded_html) == 1
    assert "pyvis-graph" in embedded_html[0]
    assert len(fake_st.downloads) == 5
    assert fake_st.downloads[0][1].startswith(b"%PDF-1.7")
    assert any("CSV" in lbl for lbl, _d, _n in fake_st.downloads)
    assert any("SHA-256" in lbl for lbl, _d, _n in fake_st.downloads)
    assert any(".zip" in lbl for lbl, _d, _n in fake_st.downloads)
    assert len(fake_st.bar_charts) == 1


def test_app_handles_config_error_failed_result_and_btc_legend(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # 1. ConfigError screen
    fake_st_err = _FakeStreamlit()
    monkeypatch.setattr(ui_app, "st", fake_st_err)
    monkeypatch.setattr(
        ui_app, "load_base_config", lambda: (_ for _ in ()).throw(ConfigError("bad config"))
    )
    ui_app.main()
    assert any("系統設定錯誤" in msg for msg in fake_st_err.errors)
    assert any(FIXED_FOOTER_DISCLAIMER in msg for msg in fake_st_err.captions)

    # 2. Failed PipelineResult + empty address validation + BTC legend
    cfg = AppConfig(
        data_sources=DataSourceConfig(),
        llm=LLMConfig(provider="none"),
        rules=RuleConfig(),
        data_dir=tmp_path,
    )
    fake_st_run = _FakeStreamlit(
        chain_choice="Bitcoin",
        address_input="   ",
        clicked_buttons={"執行鏈上金流分析"},
    )
    monkeypatch.setattr(ui_app, "st", fake_st_run)
    monkeypatch.setattr(ui_app, "load_base_config", lambda: cfg)
    ui_app.main()
    assert any("請輸入有效" in msg for msg in fake_st_run.errors)

    # Failed pipeline result display
    fake_st_failed = _FakeStreamlit()
    monkeypatch.setattr(ui_app, "st", fake_st_failed)
    ui_app._render_result(PipelineResult(status="failed", warnings=["API 不可用"]))
    assert any("無法完成" in msg for msg in fake_st_failed.errors)
    assert any("API 不可用" in msg for msg in fake_st_failed.warnings)

    # BTC result shows utxo_tx_hub legend and handles missing graph/pdf cleanly
    btc_res = PipelineResult(
        status="ok",
        warnings=[],
        bundle=CaseBundle(
            case_id="case-ui-btc-ok",
            chain=Chain.BITCOIN,
            target_address=BTC_TARGET,
            transactions=[],
            coverage=Coverage(
                requested=25, returned=0, complete=True, oldest=None, newest=None, notes=[]
            ),
        ),
        findings=[],
        risk_score=0,
    )
    fake_st_btc = _FakeStreamlit()
    monkeypatch.setattr(ui_app, "st", fake_st_btc)
    ui_app._render_result(btc_res)
    btc_output = "\n".join(fake_st_btc.texts)
    assert "utxo_tx_hub" in btc_output
    assert "Powered by Etherscan" not in btc_output
    assert FIXED_FOOTER_DISCLAIMER in btc_output


def test_app_requires_user_supplied_api_keys_and_never_uses_env_fallback(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    cfg = AppConfig(
        data_sources=DataSourceConfig(),
        llm=LLMConfig(provider="none"),
        rules=RuleConfig(),
        data_dir=tmp_path,
    )

    # build_ui_env passes explicit user values only.
    env_map = build_ui_env(
        base_cfg=cfg,
        etherscan_api_key="  user-eth-val  ",
        llm_provider="none",
        llm_api_key="",
    )
    assert env_map["ETHERSCAN_API_KEY"] == "user-eth-val"
    assert env_map["LLM_PROVIDER"] == "none"
    assert env_map["LLM_API_KEY"] == ""

    called: list[AppConfig] = []

    def _fake_run(
        chain: Chain,
        address: str,
        run_cfg: AppConfig,
        *,
        limit: int = 50,
    ) -> PipelineResult:
        called.append(run_cfg)
        return _sample_evm_result()

    monkeypatch.setattr(ui_app, "load_base_config", lambda: cfg)
    monkeypatch.setattr(ui_app, "run_investigation", _fake_run)

    # 1. Ethereum query without user-entered Etherscan API key -> blocked!
    fake_st_missing_eth = _FakeStreamlit(
        chain_choice="Ethereum",
        address_input=TARGET_ETH,
        etherscan_key_input="",
        clicked_buttons={"執行鏈上金流分析"},
    )
    monkeypatch.setattr(ui_app, "st", fake_st_missing_eth)
    ui_app.main()
    assert not called
    assert any("Etherscan API Key" in msg for msg in fake_st_missing_eth.errors)

    # 2. Ethereum query WITH user-entered Etherscan API key -> runs with user's key, never prints it!
    user_key_val = "user-entered-etherscan-val"
    fake_st_with_key = _FakeStreamlit(
        chain_choice="Ethereum",
        address_input=TARGET_ETH,
        etherscan_key_input=user_key_val,
        clicked_buttons={"執行鏈上金流分析"},
    )
    monkeypatch.setattr(ui_app, "st", fake_st_with_key)
    ui_app.main()
    assert len(called) == 1
    assert called[0].data_sources.require_etherscan_api_key() == user_key_val
    assert user_key_val not in "\n".join(fake_st_with_key.texts)

    # 3. Enabling LLM provider without API key (gemini) or unverified model (openai) shows ConfigError.
    called.clear()
    fake_st_llm_err = _FakeStreamlit(
        chain_choice="Bitcoin",
        address_input=BTC_TARGET,
        llm_provider_choice="gemini",
        llm_key_input="",
        clicked_buttons={"執行鏈上金流分析"},
    )
    monkeypatch.setattr(ui_app, "st", fake_st_llm_err)
    ui_app.main()
    assert not called
    llm_input_kw = next(kw for lbl, kw in fake_st_llm_err.text_inputs if "LLM" in lbl)
    assert llm_input_kw.get("type") == "password"
    assert any("設定驗證失敗" in msg for msg in fake_st_llm_err.errors)


def test_node_details_map_and_graph_inspector_injection() -> None:
    res = _sample_evm_result()
    assert res.bundle is not None
    details = build_node_details_map(res.bundle, res.findings)

    assert TARGET_ETH in details
    assert PEER_ETH in details
    assert details[TARGET_ETH].investigable is True
    assert details[TARGET_ETH].role == "目前查詢地址"
    assert details[TARGET_ETH].outbound_count == 1
    assert details[TARGET_ETH].outbound_totals == ("2.5 USDT",)
    assert details[PEER_ETH].role == "涉入疑似態樣地址"
    assert details[PEER_ETH].inbound_totals == ("2.5 USDT",)
    assert details[PEER_ETH].patterns == ("smurfing",)

    rows = build_address_summary_rows(details)
    assert [r["地址"] for r in rows] == [TARGET_ETH, PEER_ETH]

    # BTC UTXO details include tx hub (non-investigable) and real BTC addresses (investigable).
    btc_bundle = CaseBundle(
        case_id="case-btc-detail",
        chain=Chain.BITCOIN,
        target_address=BTC_TARGET,
        transactions=[
            BtcTransaction(
                tx_hash="b" * 64,
                confirmed=True,
                block_time=T0,
                inputs=[BtcLeg(index=0, address=BTC_TARGET, value_sat=100_000)],
                outputs=[
                    BtcLeg(index=0, address="3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy", value_sat=90_000),
                    BtcLeg(index=1, address=None, value_sat=0),
                ],
                provenance=_prov("blockstream_esplora:address_txs"),
            )
        ],
        coverage=Coverage(requested=25, returned=1, complete=True, oldest=T0, newest=T0, notes=[]),
    )
    btc_details = build_node_details_map(btc_bundle, [])
    assert btc_details[BTC_TARGET].investigable is True
    assert btc_details[BTC_TARGET].outbound_totals == ("100000 sat",)
    assert btc_details["tx:" + "b" * 64].investigable is False
    assert btc_details["<non-standard-script>"].investigable is False

    # Inspector injection escapes HTML/script tags safely and includes "調查此地址" & color legend.
    base_html = (
        "<html><body><div id='mynetwork'></div><script>var network = {};</script></body></html>"
    )
    enhanced = inject_graph_node_inspector(base_html, details)
    assert "調查此地址" in enhanced
    assert "tc-node-inspector" in enhanced
    assert "tc-graph-legend" in enhanced
    assert "tc-graph-toolbar" in enhanced
    assert "放射狀展開" in enhanced
    assert "力導向排版" in enhanced
    assert "合併重複邊" in enhanced
    assert "篩選疑似／重點" in enhanced
    assert "拉開間距 +" in enhanced
    assert "avoidOverlap: 1.0" in enhanced
    assert "scaleFactor: 0.52" in enhanced
    assert "pointer-events: none !important" in enhanced
    assert "showEdge" in enhanced
    assert "複製 TxHash" in enhanced
    assert "原先查詢地址" in enhanced
    assert COLOR_PREVIOUS_TARGET in enhanced
    assert "innerHTML" not in enhanced


def test_previous_queried_address_color_role_and_legend_items() -> None:
    res = _sample_evm_result()
    assert res.bundle is not None

    # PEER_ETH was previously investigated AND is also flagged by a finding.
    details = build_node_details_map(
        res.bundle,
        res.findings,
        previous_addresses=[TARGET_ETH, PEER_ETH],
    )
    # Current target stays "目前查詢地址" (blue), NOT downgraded to previous target.
    assert details[TARGET_ETH].role == "目前查詢地址"
    assert details[TARGET_ETH].is_previous_target is False

    # Previously queried flagged address gets amber color and combined role.
    assert details[PEER_ETH].is_previous_target is True
    assert details[PEER_ETH].color == COLOR_PREVIOUS_TARGET
    assert "原先查詢地址" in details[PEER_ETH].role
    assert "涉入疑似態樣" in details[PEER_ETH].role

    # Unflagged previously queried address gets plain "原先查詢地址".
    unflagged_details = build_node_details_map(
        res.bundle,
        [],
        previous_addresses=[PEER_ETH],
    )
    assert unflagged_details[PEER_ETH].role == "原先查詢地址"
    assert unflagged_details[PEER_ETH].color == COLOR_PREVIOUS_TARGET
    assert unflagged_details[PEER_ETH].is_flagged is False

    # Legend covers all key colors for both ETH and BTC.
    eth_legend = build_graph_legend_items(Chain.ETHEREUM)
    eth_labels = " ".join(label for _c, label in eth_legend)
    assert "目前查詢地址" in eth_labels
    assert "原先查詢地址" in eth_labels
    assert "涉入疑似態樣" in eth_labels
    assert "一般關聯地址" in eth_labels

    btc_legend = build_graph_legend_items(Chain.BITCOIN)
    btc_labels = " ".join(label for _c, label in btc_legend)
    assert "UTXO 關聯邊" in btc_labels
    assert "原先查詢地址" in btc_labels


def test_selecting_address_opens_detail_dialog_and_triggers_investigation(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    res = _sample_evm_result()
    cfg = AppConfig(
        data_sources=DataSourceConfig(),
        llm=LLMConfig(provider="none"),
        rules=RuleConfig(),
        data_dir=tmp_path,
    )
    investigated: list[tuple[Chain, str]] = []

    def _fake_run(
        chain: Chain,
        address: str,
        _run_cfg: AppConfig,
        *,
        limit: int = 50,
    ) -> PipelineResult:
        investigated.append((chain, address))
        assert res.bundle is not None
        next_bundle = res.bundle.model_copy(update={"target_address": address})
        return res.model_copy(update={"bundle": next_bundle})

    # Step 1: Select row 1 (PEER_ETH) and click "調查此地址" inside the detail popup dialog.
    fake_st = _FakeStreamlit(
        chain_choice="Ethereum",
        etherscan_key_input="user-eth-session-val",
        clicked_buttons={"調查此地址"},
        selected_address_row=1,
    )
    fake_st.session_state["pipeline_result"] = res

    monkeypatch.setattr(ui_app, "st", fake_st)
    monkeypatch.setattr(ui_app, "load_base_config", lambda: cfg)
    monkeypatch.setattr(ui_app, "run_investigation", _fake_run)

    ui_app.main()
    # Dialog rendered PEER_ETH details and queued investigation + rerun!
    assert PEER_ETH in fake_st.codes
    assert fake_st.session_state.get("pending_investigate_address") == PEER_ETH
    assert fake_st.rerun_count == 1

    # Step 2: Next rerun picks up pending_investigate_address and executes run_investigation!
    fake_st._selected_address_row = None
    fake_st._clicked = set()
    ui_app.main()
    assert investigated == [(Chain.ETHEREUM, PEER_ETH)]
    assert "pending_investigate_address" not in fake_st.session_state
    # Previous target address TARGET_ETH was recorded in investigated_history and displayed!
    assert TARGET_ETH in fake_st.session_state.get("investigated_history", [])
    assert any("原先查詢地址（琥珀金標示）" in c and TARGET_ETH in c for c in fake_st.captions)


def test_pipeline_and_ui_semantic_retrieval_flow(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from tracecopilot.config import ConfigError
    from tracecopilot.llm import FakeSemanticClient
    from tracecopilot.pipeline import retrieve_case_references, save_case_result
    from tracecopilot.ui import build_retrieval_rows

    res = _sample_evm_result()
    assert res.bundle is not None
    other_bundle = res.bundle.model_copy(update={"case_id": "case-prev-saved"})
    other_res = res.model_copy(update={"bundle": other_bundle})
    save_case_result(other_res, tmp_path)

    cfg = AppConfig(
        data_sources=DataSourceConfig(),
        llm=LLMConfig(provider="none"),
        rules=RuleConfig(),
        data_dir=tmp_path,
    )

    # Pipeline retrieval succeeds with FakeSemanticClient and excludes current case_id.
    summary = retrieve_case_references(res, cfg, semantic_client=FakeSemanticClient())
    assert summary.aml_matches
    assert [m.doc.case_id for m in summary.case_matches] == ["case-prev-saved"]
    rows = build_retrieval_rows(summary.aml_matches)
    assert rows and "重排分數（Rerank）" in rows[0]

    # Pipeline retrieval rejects missing bundle, unconfigured provider, or unavailable endpoint.
    with pytest.raises(ConfigError):
        retrieve_case_references(PipelineResult(status="failed"), cfg)
    with pytest.raises(ConfigError):
        retrieve_case_references(res, cfg)
    with pytest.raises(ConfigError):
        retrieve_case_references(res, cfg, semantic_client=FakeSemanticClient(fail_embed=True))

    # UI flow 1: Clicking retrieve without selecting an embedding provider shows warning.
    fake_st_warn = _FakeStreamlit(
        llm_provider_choice="none",
        clicked_buttons={"檢索相關 AML 指引與相似歷史案件"},
    )
    fake_st_warn.session_state["pipeline_result"] = res
    monkeypatch.setattr(ui_app, "st", fake_st_warn)
    monkeypatch.setattr(ui_app, "load_base_config", lambda: cfg)
    ui_app.main()
    assert any("支援向量檢索之提供者" in w for w in fake_st_warn.warnings)

    # UI flow 2: Selecting iai + entering session key invokes retrieve_case_references and renders tables.
    fake_st_ok = _FakeStreamlit(
        llm_provider_choice="iai",
        llm_key_input="user-iai-session-val",
        clicked_buttons={"檢索相關 AML 指引與相似歷史案件"},
    )
    fake_st_ok.session_state["pipeline_result"] = res
    monkeypatch.setattr(ui_app, "st", fake_st_ok)
    monkeypatch.setattr(ui_app, "load_base_config", lambda: cfg)
    monkeypatch.setattr(
        ui_app,
        "retrieve_case_references",
        lambda r, c: retrieve_case_references(r, c, semantic_client=FakeSemanticClient()),
    )
    ui_app.main()
    assert not fake_st_ok.errors
    assert any("高科大 IAI AI Hub" in c for c in fake_st_ok.captions)
    assert any("已查證模型" in lbl for lbl, _opts in fake_st_ok.selectboxes)
    assert any("向量模型：fake-embedding" in c for c in fake_st_ok.captions)
    assert any("最相關 AML 參考指引" in w for w in fake_st_ok.texts)
    assert any("最相似本機歷史案件" in w for w in fake_st_ok.texts)

    env_with_model = build_ui_env(
        base_cfg=cfg,
        etherscan_api_key="",
        llm_provider="iai",
        llm_api_key="user-iai-session-val",
        llm_model="Furen-omni",
    )
    assert env_with_model["LLM_MODEL"] == "Furen-omni"


def test_navigation_history_back_forward_and_breadcrumb(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from tracecopilot.ui import format_nav_breadcrumb

    res_a = _sample_evm_result()
    assert res_a.bundle is not None
    res_b = res_a.model_copy(
        update={
            "bundle": res_a.bundle.model_copy(
                update={"case_id": "case-b", "target_address": PEER_ETH}
            )
        }
    )
    res_failed = PipelineResult(status="failed", warnings=["API error"])

    # Pure breadcrumb formatting (empty, 3-step with failure, long >6 window).
    assert format_nav_breadcrumb([], 0) == ""
    crumb_3 = format_nav_breadcrumb([res_a, res_b, res_failed], 1)
    assert "第 2 / 3 頁" in crumb_3
    assert "【0x222222...222222】" in crumb_3
    assert "查詢失敗" in crumb_3
    crumb_long = format_nav_breadcrumb([res_a] * 8, 4)
    assert "第 5 / 8 頁" in crumb_long
    assert "..." in crumb_long

    # End-to-end Back / Forward session flow (0 extra API calls on navigation!).
    cfg = AppConfig(
        data_sources=DataSourceConfig(),
        llm=LLMConfig(provider="none"),
        rules=RuleConfig(),
        data_dir=tmp_path,
    )
    fake_st = _FakeStreamlit()
    fake_st.session_state["nav_history"] = [res_a, res_b, res_failed]
    fake_st.session_state["nav_index"] = 2
    fake_st.session_state["pipeline_result"] = res_failed

    monkeypatch.setattr(ui_app, "st", fake_st)
    monkeypatch.setattr(ui_app, "load_base_config", lambda: cfg)

    # 1. From failed page (index 2), click "← 回到上一頁" -> restores res_b (index 1) + queues sidebar sync.
    fake_st._clicked = {"← 回到上一頁"}
    ui_app.main()
    assert fake_st.session_state["nav_index"] == 1
    assert fake_st.session_state["pipeline_result"] == res_b
    assert fake_st.session_state["pending_sync_address"] == PEER_ETH
    assert fake_st.rerun_count == 1

    # 2. Next run applies pending_sync_address into sidebar input; clicking Back again goes to res_a (index 0).
    ui_app.main()
    assert fake_st.session_state["target_address_input"] == PEER_ETH
    assert fake_st.session_state["nav_index"] == 0
    assert fake_st.session_state["pipeline_result"] == res_a
    assert fake_st.rerun_count == 2

    # 3. On page 0, Back button is disabled (does not decrement or rerun).
    ui_app.main()
    assert fake_st.session_state["nav_index"] == 0
    assert fake_st.rerun_count == 2

    # 4. Click "前進下一頁 →" -> restores res_b (index 1).
    fake_st._clicked = {"前進下一頁 →"}
    ui_app.main()
    assert fake_st.session_state["nav_index"] == 1
    assert fake_st.session_state["pipeline_result"] == res_b
    assert fake_st.rerun_count == 3

    # 5. Pushing a brand-new result from index 1 truncates the old forward tail (res_failed).
    res_d = res_a.model_copy(
        update={
            "bundle": res_a.bundle.model_copy(
                update={"case_id": "case-d", "target_address": "0x" + "3" * 40}
            )
        }
    )
    ui_app._push_navigation_result(res_d)
    assert len(fake_st.session_state["nav_history"]) == 3
    assert fake_st.session_state["nav_history"][-1] == res_d
    assert fake_st.session_state["nav_index"] == 2


def test_local_address_tag_storage_and_ui_integration(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from tracecopilot.pipeline import (
        delete_address_tag,
        load_address_tags,
        normalize_tag_key,
        upsert_address_tag,
    )
    from tracecopilot.ui import (
        build_tags_summary_rows,
        format_nav_breadcrumb,
    )

    # 1. Storage starts strictly empty (zero pre-loaded identity labels).
    assert load_address_tags(tmp_path) == {}
    assert normalize_tag_key("0xAbCd") == "0xabcd"
    assert normalize_tag_key("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa") == (
        "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa"
    )

    # Validation rejects empty address or empty label.
    with pytest.raises(ValueError, match="地址"):
        upsert_address_tag(tmp_path, address="   ", label="A")
    with pytest.raises(ValueError, match="標籤名稱"):
        upsert_address_tag(tmp_path, address=TARGET_ETH, label=" \n\t ")

    # Upsert persists to address_tags.json and reloads cleanly (with control-char cleanup).
    saved = upsert_address_tag(
        tmp_path,
        address=TARGET_ETH.upper(),
        label="待查中繼\n錢包A",
        category="待深入查核",
        note="人工複核備註",
    )
    assert saved.address == TARGET_ETH
    assert saved.label == "待查中繼 錢包A"
    reloaded = load_address_tags(tmp_path)
    assert TARGET_ETH in reloaded
    assert reloaded[TARGET_ETH].category == "待深入查核"
    tag_rows = build_tags_summary_rows(reloaded)
    assert len(tag_rows) == 1
    assert tag_rows[0]["標籤名稱"] == "待查中繼 錢包A"

    # View-models reflect custom tags across node details, summary rows, tx rows, breadcrumb & inspector.
    res = _sample_evm_result()
    assert res.bundle is not None
    details = build_node_details_map(res.bundle, res.findings, user_tags=reloaded)
    assert details[TARGET_ETH].user_tag == "待查中繼 錢包A"
    assert details[TARGET_ETH].user_tag_category == "待深入查核"
    addr_rows = build_address_summary_rows(details)
    assert addr_rows[0]["人工自訂標籤"] == "[待深入查核] 待查中繼 錢包A"
    tx_rows = build_transactions_rows(res.bundle, user_tags=reloaded)
    assert "[待查中繼 錢包A]" in tx_rows[0]["來源（From / Inputs）"]
    crumb = format_nav_breadcrumb([res], 0, user_tags=reloaded)
    assert "待查中繼 錢包A" in crumb

    enhanced = inject_graph_node_inspector("<html><body></body></html>", details)
    assert "triggerParentTagAction" in enhanced
    assert "儲存標籤" in enhanced
    assert "待查中繼 錢包A" in enhanced
    assert "innerHTML" not in enhanced

    # Corrupt address_tags.json falls back cleanly to empty map.
    bad_dir = tmp_path / "corrupt"
    bad_dir.mkdir()
    (bad_dir / "address_tags.json").write_text("{broken json", encoding="utf-8")
    assert load_address_tags(bad_dir) == {}

    # Delete removes persisted tag and returns False on missing tag.
    assert delete_address_tag(tmp_path, TARGET_ETH) is True
    assert delete_address_tag(tmp_path, TARGET_ETH) is False
    assert load_address_tags(tmp_path) == {}

    # 2. End-to-end UI flow: sidebar Save Tag -> renders in UI -> dialog Save Tag -> sidebar Delete Tag.
    cfg = AppConfig(
        data_sources=DataSourceConfig(),
        llm=LLMConfig(provider="none"),
        rules=RuleConfig(),
        data_dir=tmp_path,
    )
    fake_st = _FakeStreamlit(clicked_buttons={"儲存標籤"})
    fake_st.session_state["pipeline_result"] = res
    fake_st.session_state["sidebar_tag_addr_input"] = PEER_ETH
    fake_st.session_state["sidebar_tag_label_input"] = "對手錢包B"
    fake_st.session_state["sidebar_tag_note_input"] = "人工核實"
    monkeypatch.setattr(ui_app, "st", fake_st)
    monkeypatch.setattr(ui_app, "load_base_config", lambda: cfg)
    ui_app.main()
    assert PEER_ETH in load_address_tags(tmp_path)
    assert any("已儲存標籤：對手錢包B" in s for s in fake_st.successes)

    # Sidebar Delete Tag removes PEER_ETH cleanly.
    fake_st._clicked = {"刪除標籤"}
    ui_app.main()
    assert PEER_ETH not in load_address_tags(tmp_path)
    assert any("已移除該地址之本機標籤" in s for s in fake_st.successes)


def test_historical_bridge_txs_preserved_across_high_volume_hop(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from tracecopilot.ui import collect_historical_bridge_txs

    res_a = _sample_evm_result()
    assert res_a.bundle is not None
    third_eth = "0x" + "9" * 40

    # Simulate hopping from TARGET_ETH -> PEER_ETH (high-volume hub whose newest txs omit TARGET_ETH).
    hub_tx = EvmTransfer(
        tx_hash="0x" + "f" * 64,
        log_index=0,
        block_time=T0,
        from_addr=PEER_ETH,
        to_addr=third_eth,
        asset_symbol="USDT",
        asset_contract="0xdac17f958d2ee523a2206206994597c13d831ec7",
        decimals=6,
        amount_raw="5000000",
        amount=Decimal("5"),
        provenance=_prov("etherscan_v2:tokentx"),
    )
    bundle_b = CaseBundle(
        case_id="case-hub-b",
        chain=Chain.ETHEREUM,
        target_address=PEER_ETH,
        transactions=[hub_tx],
        coverage=Coverage(requested=50, returned=1, complete=False, oldest=T0, newest=T0, notes=[]),
    )
    graph_file = tmp_path / "hub.html"
    graph_file.write_text("<html><body><div id='mynetwork'></div></body></html>", encoding="utf-8")
    res_b = PipelineResult(
        status="ok",
        bundle=bundle_b,
        findings=[],
        risk_score=0,
        graph_html_path=str(graph_file),
    )

    bridge = collect_historical_bridge_txs(
        bundle_b,
        [res_a.bundle],
        previous_addresses=[TARGET_ETH],
    )
    assert len(bridge) == 1
    assert bridge[0].tx_hash == TX_1

    details = build_node_details_map(
        bundle_b,
        [],
        previous_addresses=[TARGET_ETH],
        bridge_transactions=bridge,
    )
    assert TARGET_ETH in details
    assert details[TARGET_ETH].is_previous_target is True
    assert details[TARGET_ETH].color == COLOR_PREVIOUS_TARGET
    assert details[TARGET_ETH].role == "原先查詢地址（跨頁歷史關聯）"

    html_out = inject_graph_node_inspector(
        "<html><body></body></html>",
        details,
        bridge_transactions=bridge,
    )
    assert "tc-graph-bridge-data" in html_out
    assert "bridge:evm:" in html_out
    assert TARGET_ETH in html_out

    # BTC UTXO bridge carry-over check
    btc_prev = "bc1qprev000"
    btc_cur = "bc1qcur000"
    btc_bridge_tx = BtcTransaction(
        tx_hash="c" * 64,
        confirmed=True,
        block_time=T0,
        inputs=[BtcLeg(index=0, address=btc_prev, value_sat=50_000)],
        outputs=[BtcLeg(index=0, address=btc_cur, value_sat=49_000)],
        provenance=_prov("blockstream_esplora:address_txs"),
    )
    btc_bundle_prev = CaseBundle(
        case_id="btc-prev",
        chain=Chain.BITCOIN,
        target_address=btc_prev,
        transactions=[btc_bridge_tx],
        coverage=Coverage(requested=25, returned=1, complete=True, oldest=T0, newest=T0, notes=[]),
    )
    btc_bundle_cur = CaseBundle(
        case_id="btc-cur",
        chain=Chain.BITCOIN,
        target_address=btc_cur,
        transactions=[],
        coverage=Coverage(
            requested=25, returned=0, complete=False, oldest=None, newest=None, notes=[]
        ),
    )
    btc_bridge = collect_historical_bridge_txs(
        btc_bundle_cur,
        [btc_bundle_prev],
        previous_addresses=[btc_prev],
    )
    assert len(btc_bridge) == 1
    btc_details = build_node_details_map(
        btc_bundle_cur,
        [],
        previous_addresses=[btc_prev],
        bridge_transactions=btc_bridge,
    )
    btc_html = inject_graph_node_inspector(
        "<html><body></body></html>",
        btc_details,
        chain=Chain.BITCOIN,
        bridge_transactions=btc_bridge,
    )
    assert "bridge:btc:in:" in btc_html

    # End-to-end UI flow displays bridge continuity info banner!
    cfg = AppConfig(
        data_sources=DataSourceConfig(),
        llm=LLMConfig(provider="none"),
        rules=RuleConfig(),
        data_dir=tmp_path,
    )
    fake_st = _FakeStreamlit()
    fake_st.session_state["nav_history"] = [res_a, res_b]
    fake_st.session_state["nav_index"] = 1
    fake_st.session_state["investigated_history"] = [TARGET_ETH]
    fake_st.session_state["pipeline_result"] = res_b
    monkeypatch.setattr(ui_app, "st", fake_st)
    monkeypatch.setattr(ui_app, "load_base_config", lambda: cfg)
    ui_app.main()
    assert any("已自動從瀏覽歷程補齊" in msg for msg in fake_st.infos)


def test_local_env_defaults_auto_populate_sidebar_without_leaking_secrets(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    dummy_eth_val = "local-dotenv-eth-placeholder-val"
    dummy_iai_val = "local-dotenv-iai-placeholder-val"
    tmp_env = tmp_path / ".env"
    tmp_env.write_text(
        "\n".join(
            [
                f"ETHERSCAN_API_KEY={dummy_eth_val}",
                "LLM_PROVIDER=iai",
                "LLM_MODEL=Furen-std",
                f"LLM_API_KEY={dummy_iai_val}",
                f"TRACECOPILOT_DATA_DIR={tmp_path.as_posix()}",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    for var in ("ETHERSCAN_API_KEY", "LLM_PROVIDER", "LLM_MODEL", "LLM_API_KEY", "IAI_API_KEY"):
        monkeypatch.delenv(var, raising=False)

    loaded_cfg = ui_app.load_base_config(env_file=tmp_env)
    assert loaded_cfg.data_sources.require_etherscan_api_key() == dummy_eth_val
    assert loaded_cfg.llm.provider == "iai"
    assert loaded_cfg.llm.model == "Furen-std"
    assert loaded_cfg.llm.require_api_key() == dummy_iai_val

    executed_cfgs: list[AppConfig] = []

    def _fake_run(
        chain: Chain,
        address: str,
        run_cfg: AppConfig,
        *,
        limit: int = 50,
    ) -> PipelineResult:
        executed_cfgs.append(run_cfg)
        return _sample_evm_result()

    fake_st = _FakeStreamlit(
        chain_choice="Ethereum",
        address_input=TARGET_ETH,
        clicked_buttons={"執行鏈上金流分析"},
    )
    monkeypatch.setattr(ui_app, "st", fake_st)
    monkeypatch.setattr(ui_app, "load_base_config", lambda: loaded_cfg)
    monkeypatch.setattr(ui_app, "run_investigation", _fake_run)

    ui_app.main()

    assert len(executed_cfgs) == 1
    assert executed_cfgs[0].data_sources.require_etherscan_api_key() == dummy_eth_val
    assert executed_cfgs[0].llm.provider == "iai"
    assert executed_cfgs[0].llm.model == "Furen-std"
    assert executed_cfgs[0].llm.require_api_key() == dummy_iai_val
    assert any("已自動套用本機 .env 設定" in c for c in fake_st.captions)

    rendered_text = "\n".join(fake_st.texts)
    assert dummy_eth_val not in rendered_text
    assert dummy_iai_val not in rendered_text
