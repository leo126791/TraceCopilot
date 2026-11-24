"""Manual-only live smoke tests hitting real Etherscan V2 and Blockstream Esplora APIs.

Run ONLY when explicitly requested by a human via ``make live-smoke``.
Never runs in CI or ``make test`` (excluded by ``-m "not live"``).
Uses only well-known public addresses (never real cases or victim addresses).
"""

from __future__ import annotations

from pathlib import Path

import pytest

from tracecopilot.config import load_config
from tracecopilot.domain import Chain
from tracecopilot.pipeline import list_saved_cases, load_case_result, run_investigation

# Publicly documented addresses for smoke testing only (no real cases / no victim data).
PUBLIC_ETH_ADDRESS = "0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045"
PUBLIC_BTC_ADDRESS = "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa"


@pytest.mark.live
def test_live_etherscan_v2_end_to_end(tmp_path: Path) -> None:
    cfg = load_config().model_copy(update={"data_dir": tmp_path})
    result = run_investigation(
        Chain.ETHEREUM,
        PUBLIC_ETH_ADDRESS,
        cfg,
        limit=20,
        case_id="live-smoke-eth",
    )

    assert result.status in {"ok", "degraded"}, f"Live ETH failed: {result.warnings}"
    assert result.bundle is not None
    assert len(result.bundle.transactions) > 0
    assert result.graph_html_path is not None
    assert Path(result.graph_html_path).is_file()
    assert result.report_pdf_path is not None
    assert Path(result.report_pdf_path).read_bytes().startswith(b"%PDF-")

    saved = list_saved_cases(tmp_path)
    assert len(saved) == 1
    assert load_case_result(saved[0]) == result


@pytest.mark.live
def test_live_blockstream_esplora_end_to_end(tmp_path: Path) -> None:
    cfg = load_config().model_copy(update={"data_dir": tmp_path})
    result = run_investigation(
        Chain.BITCOIN,
        PUBLIC_BTC_ADDRESS,
        cfg,
        limit=25,
        case_id="live-smoke-btc",
    )

    assert result.status in {"ok", "degraded"}, f"Live BTC failed: {result.warnings}"
    assert result.bundle is not None
    assert len(result.bundle.transactions) > 0
    assert result.graph_html_path is not None
    graph_html = Path(result.graph_html_path).read_text(encoding="utf-8")
    assert "utxo_tx_hub" in graph_html
    assert result.report_pdf_path is not None
    assert Path(result.report_pdf_path).read_bytes().startswith(b"%PDF-")

    saved = list_saved_cases(tmp_path)
    assert len(saved) == 1
    assert load_case_result(saved[0]) == result
