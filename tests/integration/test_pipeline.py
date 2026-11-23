"""End-to-end offline integration tests for tracecopilot.pipeline and degradation paths."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
import responses
from pydantic import SecretStr

from tracecopilot.config import AppConfig, DataSourceConfig, LLMConfig, load_rule_config
from tracecopilot.domain import (
    CaseBundle,
    Chain,
    EvidenceRef,
    Finding,
    LLMExplanation,
    RedFlag,
)
from tracecopilot.llm import FakeLLMClient
from tracecopilot.pipeline import (
    list_saved_cases,
    load_case_result,
    run_investigation,
    save_case_result,
)

REPO_ROOT = Path(__file__).resolve().parents[2]
FIXTURES = REPO_ROOT / "tests" / "fixtures"
RULES_TOML = REPO_ROOT / "config" / "rules.toml"
TYPOLOGY_TOML = REPO_ROOT / "config" / "typology_reference.toml"

ETH_ADDR = "0xdAC17F958D2ee523a2206206994597C13D831ec7"
ETH_ADDR_LOWER = ETH_ADDR.lower()
BTC_ADDR = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"
ETH_URL = "https://api.etherscan.io/v2/api"
BTC_URL = "https://blockstream.info/api"
TX_ETH_1 = "0x" + "a" * 64
TX_FAKE = "0x" + "f" * 64


def _fixture(name: str) -> Any:
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))


def _app_config(
    tmp_path: Path,
    *,
    with_eth_key: bool = True,
    max_input_items: int = 50,
) -> AppConfig:
    return AppConfig(
        data_sources=DataSourceConfig(
            etherscan_api_key=SecretStr("dummy-eth-key") if with_eth_key else None,
            etherscan_base_url=ETH_URL,
            etherscan_chain_id=1,
            etherscan_rps=100.0,
            blockstream_base_url=BTC_URL,
            blockstream_rps=100.0,
            http_timeout_s=5.0,
            http_max_retries=1,
        ),
        llm=LLMConfig(
            provider="none",
            max_input_items=max_input_items,
            max_output_tokens=1000,
            timeout_s=30.0,
        ),
        rules=load_rule_config(RULES_TOML),
        log_level="INFO",
        data_dir=tmp_path,
    )


def _valid_eth_explanation() -> LLMExplanation:
    return LLMExplanation(
        case_summary_zh="已整理目標地址之鏈上移轉紀錄，供專責人員複核。",
        red_flags=[
            RedFlag(
                pattern="smurfing",
                explanation_zh=f"交易 {TX_ETH_1} 移轉 2.5 USDT。",
                evidence=[
                    EvidenceRef(
                        tx_hash=TX_ETH_1,
                        log_index=3,
                        from_addr=ETH_ADDR_LOWER,
                        to_addr="0x" + "3" * 40,
                        asset_symbol="USDT",
                        amount="2.5",
                        time_utc="2025-11-14T12:01:00Z",
                    )
                ],
            )
        ],
    )


def _mock_etherscan_ok() -> None:
    responses.add(responses.GET, ETH_URL, json=_fixture("etherscan_txlist_page1.json"))
    responses.add(responses.GET, ETH_URL, json=_fixture("etherscan_tokentx_page1.json"))


@pytest.mark.pdf
@responses.activate
def test_full_evm_pipeline_happy_path_with_verified_llm_and_persistence(tmp_path: Path) -> None:
    _mock_etherscan_ok()
    cfg = _app_config(tmp_path)
    fake_llm = FakeLLMClient([_valid_eth_explanation()])

    result = run_investigation(
        Chain.ETHEREUM,
        ETH_ADDR,
        cfg,
        limit=20,
        case_id="case-int-eth-ok",
        llm_client=fake_llm,
        typology_path=TYPOLOGY_TOML,
        retry_wait_s=0.0,
    )

    assert result.status == "ok"
    assert result.bundle is not None
    assert result.bundle.case_id == "case-int-eth-ok"
    assert result.risk_score == 0
    assert result.explanation is not None
    assert result.grounding is not None
    assert result.grounding.all_verified is True

    assert result.graph_html_path is not None
    assert Path(result.graph_html_path).is_file()
    assert result.report_pdf_path is not None
    assert Path(result.report_pdf_path).read_bytes().startswith(b"%PDF-")

    # Persisted JSON under data/cases/ round-trips cleanly.
    saved = list_saved_cases(tmp_path)
    assert len(saved) == 1
    assert load_case_result(saved[0]) == result


@pytest.mark.pdf
@responses.activate
def test_rule_only_mode_and_btc_end_to_end(tmp_path: Path) -> None:
    responses.add(
        responses.GET,
        f"{BTC_URL}/address/{BTC_ADDR}/txs",
        json=_fixture("blockstream_txs_page1.json"),
    )
    cfg = _app_config(tmp_path)

    result = run_investigation(
        Chain.BITCOIN,
        BTC_ADDR,
        cfg,
        limit=25,
        case_id="case-int-btc-none",
        typology_path=TYPOLOGY_TOML,
        retry_wait_s=0.0,
    )

    assert result.status == "ok"
    assert result.bundle is not None
    assert result.bundle.chain == Chain.BITCOIN
    assert result.explanation is None
    assert result.grounding is None
    assert any("LLM_PROVIDER=none" in w for w in result.warnings)
    assert result.graph_html_path is not None
    assert Path(result.graph_html_path).is_file()
    assert result.report_pdf_path is not None
    assert Path(result.report_pdf_path).read_bytes().startswith(b"%PDF-")


@responses.activate
def test_llm_unavailable_and_invalid_output_degrade_without_crashing(tmp_path: Path) -> None:
    cfg = _app_config(tmp_path)

    def _noop_pdf(**kwargs: Any) -> Path:
        out: Path = kwargs["output_path"]
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_bytes(b"%PDF-stub")
        return out

    # Case 1: LLMUnavailable (timeout retries exhausted)
    _mock_etherscan_ok()
    timeout_llm = FakeLLMClient([TimeoutError("boom"), TimeoutError("boom"), TimeoutError("boom")])
    res_unavail = run_investigation(
        Chain.ETHEREUM,
        ETH_ADDR,
        cfg,
        limit=20,
        case_id="case-llm-unavail",
        llm_client=timeout_llm,
        pdf_exporter=_noop_pdf,
        typology_path=TYPOLOGY_TOML,
        retry_wait_s=0.0,
    )
    assert res_unavail.status == "degraded"
    assert res_unavail.bundle is not None
    assert res_unavail.explanation is None
    assert res_unavail.grounding is None
    assert res_unavail.graph_html_path is not None
    assert res_unavail.report_pdf_path is not None
    assert any("LLM 解釋不可用" in w for w in res_unavail.warnings)

    # Case 2: LLMOutputInvalid (bad JSON twice)
    responses.reset()
    _mock_etherscan_ok()
    bad_llm = FakeLLMClient(["not-json", "still-not-json"])
    res_invalid = run_investigation(
        Chain.ETHEREUM,
        ETH_ADDR,
        cfg,
        limit=20,
        case_id="case-llm-invalid",
        llm_client=bad_llm,
        pdf_exporter=_noop_pdf,
        typology_path=TYPOLOGY_TOML,
        retry_wait_s=0.0,
    )
    assert res_invalid.status == "degraded"
    assert res_invalid.explanation is None
    assert res_invalid.grounding is None
    assert any("LLM 解釋不可用" in w for w in res_invalid.warnings)


@responses.activate
def test_grounding_mismatch_and_llm_truncation_degrade_cleanly(tmp_path: Path) -> None:
    _mock_etherscan_ok()
    cfg = _app_config(tmp_path, max_input_items=1)

    fabricated = LLMExplanation(
        case_summary_zh="摘要正常。",
        red_flags=[
            RedFlag(
                pattern="smurfing",
                explanation_zh="引用捏造交易。",
                evidence=[EvidenceRef(tx_hash=TX_FAKE, amount="999")],
            )
        ],
    )
    fake_llm = FakeLLMClient([fabricated])

    def _noop_pdf(**kwargs: Any) -> Path:
        out: Path = kwargs["output_path"]
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_bytes(b"%PDF-stub")
        return out

    res = run_investigation(
        Chain.ETHEREUM,
        ETH_ADDR,
        cfg,
        limit=20,
        case_id="case-grounding-fail",
        llm_client=fake_llm,
        pdf_exporter=_noop_pdf,
        typology_path=TYPOLOGY_TOML,
        retry_wait_s=0.0,
    )
    assert res.status == "degraded"
    assert res.explanation is not None
    assert res.grounding is not None
    assert res.grounding.all_verified is False
    assert any("待人工複核" in w for w in res.warnings)
    assert any("截斷" in w for w in res.warnings)


@responses.activate
def test_graph_or_pdf_failure_degrades_independently(tmp_path: Path) -> None:
    cfg = _app_config(tmp_path)

    def _boom_graph(
        bundle: CaseBundle,
        findings: list[Finding],
        output_path: Path,
    ) -> tuple[Path, object]:
        msg = "pyvis render failed"
        raise RuntimeError(msg)

    def _noop_pdf(**kwargs: Any) -> Path:
        out: Path = kwargs["output_path"]
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_bytes(b"%PDF-stub")
        return out

    def _boom_pdf(**kwargs: Any) -> Path:
        msg = "weasyprint missing pango"
        raise OSError(msg)

    # Graph fails -> PDF still generated!
    _mock_etherscan_ok()
    res_no_graph = run_investigation(
        Chain.ETHEREUM,
        ETH_ADDR,
        cfg,
        limit=20,
        case_id="case-graph-err",
        graph_exporter=_boom_graph,
        pdf_exporter=_noop_pdf,
        typology_path=TYPOLOGY_TOML,
        retry_wait_s=0.0,
    )
    assert res_no_graph.status == "degraded"
    assert res_no_graph.graph_html_path is None
    assert res_no_graph.report_pdf_path is not None
    assert any("圖譜" in w for w in res_no_graph.warnings)

    # PDF fails -> Graph still generated!
    responses.reset()
    _mock_etherscan_ok()
    res_no_pdf = run_investigation(
        Chain.ETHEREUM,
        ETH_ADDR,
        cfg,
        limit=20,
        case_id="case-pdf-err",
        pdf_exporter=_boom_pdf,
        typology_path=TYPOLOGY_TOML,
        retry_wait_s=0.0,
    )
    assert res_no_pdf.status == "degraded"
    assert res_no_pdf.graph_html_path is not None
    assert res_no_pdf.report_pdf_path is None
    assert any("PDF" in w for w in res_no_pdf.warnings)


@responses.activate
def test_ingest_partial_and_total_failure_behavior(tmp_path: Path) -> None:
    cfg = _app_config(tmp_path)

    # 1. Invalid address -> status="failed", no exception raised.
    bad_addr = run_investigation(
        Chain.ETHEREUM,
        "0xNOT_VALID",
        cfg,
        limit=20,
        typology_path=TYPOLOGY_TOML,
        retry_wait_s=0.0,
    )
    assert bad_addr.status == "failed"
    assert bad_addr.bundle is None
    assert bad_addr.warnings

    # 2. Missing ETHERSCAN_API_KEY -> status="failed", no crash.
    no_key_res = run_investigation(
        Chain.ETHEREUM,
        ETH_ADDR,
        _app_config(tmp_path, with_eth_key=False),
        limit=20,
        typology_path=TYPOLOGY_TOML,
        retry_wait_s=0.0,
    )
    assert no_key_res.status == "failed"
    assert any("ETHERSCAN_API_KEY" in w for w in no_key_res.warnings)

    # 3. Total upstream 500 failure -> status="failed".
    for _ in range(2):
        responses.add(responses.GET, ETH_URL, status=500, body="down")
    upstream_fail = run_investigation(
        Chain.ETHEREUM,
        ETH_ADDR,
        cfg,
        limit=20,
        typology_path=TYPOLOGY_TOML,
        retry_wait_s=0.0,
    )
    assert upstream_fail.status == "failed"
    assert upstream_fail.bundle is None

    # 4. Partial ingest (txlist ok, tokentx 503) -> continues as status="degraded".
    responses.reset()
    responses.add(responses.GET, ETH_URL, json=_fixture("etherscan_txlist_page1.json"))
    for _ in range(2):
        responses.add(responses.GET, ETH_URL, status=503, body="busy")

    def _noop_pdf(**kwargs: Any) -> Path:
        out: Path = kwargs["output_path"]
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_bytes(b"%PDF-stub")
        return out

    partial = run_investigation(
        Chain.ETHEREUM,
        ETH_ADDR,
        cfg,
        limit=20,
        case_id="case-partial",
        pdf_exporter=_noop_pdf,
        typology_path=TYPOLOGY_TOML,
        retry_wait_s=0.0,
    )
    assert partial.status == "degraded"
    assert partial.bundle is not None
    assert partial.bundle.coverage.complete is False
    assert any("不完整" in w or "complete=False" in w for w in partial.warnings)

    # Storage helper handles empty/nonexistent directory and explicit save/load.
    assert list_saved_cases(tmp_path / "empty_dir") == []
    custom_path = save_case_result(partial, tmp_path / "alt")
    assert load_case_result(custom_path) == partial
