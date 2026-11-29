"""Unit, HTTP mock, report, evidence-pack, and UI tests for Route A Multi-Chain EVM support
via Etherscan API V2 ``chainid`` (``config/evm_chains.toml`` & ``v3`` contracts).
"""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

import pytest
import responses
from pydantic import SecretStr

from tests.unit.test_ui import _FakeStreamlit
from tracecopilot.config import (
    AppConfig,
    ConfigError,
    DataSourceConfig,
    LLMConfig,
    load_config,
    load_evm_chains_catalog,
    load_rule_config,
    resolve_evm_chain_spec,
)
from tracecopilot.detect import FreshWalletThroughputDetector
from tracecopilot.domain import CaseBundle, Chain, Coverage, EvmTransfer, PipelineResult, Provenance
from tracecopilot.ingest import (
    BlockstreamClient,
    EtherscanClient,
    UpstreamAPIError,
    enrich_bundle_with_upstream_hops,
    ingest_address,
)
from tracecopilot.pipeline import analyze_case_forensics, build_evidence_package
from tracecopilot.report import render_report_html
from tracecopilot.ui import (
    app as ui_app,
)
from tracecopilot.ui import (
    build_ui_env,
    collect_historical_bridge_txs,
    format_chain_display,
    format_nav_breadcrumb,
)

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_RULES = load_rule_config(REPO_ROOT / "config" / "rules.toml")
ETH_URL = "https://api.etherscan.io/v2/api"

T0 = datetime(2026, 11, 29, 4, 0, 0, tzinfo=UTC)
TARGET_ADDR = "0x" + "1" * 40
PEER_ADDR = "0x" + "2" * 40
UPSTREAM_ADDR = "0x" + "3" * 40


def _ds_cfg(chain_id: int = 1) -> DataSourceConfig:
    return DataSourceConfig(
        etherscan_api_key=SecretStr("dummy-v2-val"),
        etherscan_base_url=ETH_URL,
        etherscan_chain_id=chain_id,
        etherscan_rps=100.0,
        http_timeout_s=5.0,
        http_max_retries=2,
    )


def test_evm_chains_catalog_and_env_chain_id_parsing(tmp_path: Path) -> None:
    catalog = load_evm_chains_catalog(REPO_ROOT / "config" / "evm_chains.toml")
    by_id = {c.chain_id: c for c in catalog.chains}

    # 6 Free-Tier + 4 Paid-Tier chains present with accurate native symbols.
    assert {1, 137, 42161, 59144, 534352, 5000}.issubset(by_id)
    assert {56, 8453, 10, 43114}.issubset(by_id)
    assert by_id[1].native_symbol == "ETH" and by_id[1].free_tier is True
    assert by_id[137].native_symbol == "POL" and by_id[137].free_tier is True
    assert by_id[5000].native_symbol == "MNT" and by_id[5000].free_tier is True
    assert by_id[56].native_symbol == "BNB" and by_id[56].free_tier is False
    assert by_id[43114].native_symbol == "AVAX" and by_id[43114].free_tier is False

    # Fallback for custom/unlisted chain_id
    fallback = resolve_evm_chain_spec(999999, path=tmp_path / "missing.toml")
    assert fallback.chain_id == 999999
    assert fallback.native_symbol == "ETH"
    assert fallback.free_tier is False

    # ETHERSCAN_CHAIN_ID env parsing and validation
    cfg_poly = load_config(env={"ETHERSCAN_CHAIN_ID": "137", "LLM_PROVIDER": "none"})
    assert cfg_poly.data_sources.etherscan_chain_id == 137

    with pytest.raises(ConfigError, match="ETHERSCAN_CHAIN_ID"):
        load_config(env={"ETHERSCAN_CHAIN_ID": "0", "LLM_PROVIDER": "none"})
    with pytest.raises(ConfigError, match="ETHERSCAN_CHAIN_ID"):
        load_config(env={"ETHERSCAN_CHAIN_ID": "abc", "LLM_PROVIDER": "none"})


@responses.activate
def test_polygon_ingestion_native_pol_bridged_usdce_and_same_chain_upstream(
    tmp_path: Path,
) -> None:
    t_now = str(int(T0.timestamp()))
    t_prev = str(int((T0 - timedelta(hours=1)).timestamp()))
    seen_chain_ids: list[str] = []

    def _poly_cb(request: Any) -> tuple[int, dict[str, str], str]:
        q = {k: v[0] for k, v in parse_qs(urlparse(str(request.url)).query).items()}
        seen_chain_ids.append(q.get("chainid", ""))
        addr = q.get("address", "").lower()
        action = q.get("action", "")

        if addr == TARGET_ADDR and action == "txlist":
            return (
                200,
                {"Content-Type": "application/json"},
                json.dumps(
                    {
                        "status": "1",
                        "message": "OK",
                        "result": [
                            {
                                "hash": "0x" + "a" * 64,
                                "from": PEER_ADDR,
                                "to": TARGET_ADDR,
                                "value": "5000000000000000000",  # 5 POL gas
                                "timeStamp": t_now,
                            }
                        ],
                    }
                ),
            )
        if addr == TARGET_ADDR and action == "tokentx":
            return (
                200,
                {"Content-Type": "application/json"},
                json.dumps(
                    {
                        "status": "1",
                        "message": "OK",
                        "result": [
                            {
                                "hash": "0x" + "b" * 64,
                                "logIndex": "2",
                                "from": PEER_ADDR,
                                "to": TARGET_ADDR,
                                "value": "12000000000",  # 12,000 USDC.e
                                "tokenDecimal": "6",
                                "tokenSymbol": "USDC.e",
                                "contractAddress": "0x2791bca1f2de4661ed88a30c99a7a9449aa84174",
                                "timeStamp": t_now,
                            }
                        ],
                    }
                ),
            )
        if addr == PEER_ADDR and action == "tokentx":
            return (
                200,
                {"Content-Type": "application/json"},
                json.dumps(
                    {
                        "status": "1",
                        "message": "OK",
                        "result": [
                            {
                                "hash": "0x" + "c" * 64,
                                "logIndex": "0",
                                "from": UPSTREAM_ADDR,
                                "to": PEER_ADDR,
                                "value": "12000000000",
                                "tokenDecimal": "6",
                                "tokenSymbol": "USDC.e",
                                "contractAddress": "0x2791bca1f2de4661ed88a30c99a7a9449aa84174",
                                "timeStamp": t_prev,
                            }
                        ],
                    }
                ),
            )
        return (
            200,
            {"Content-Type": "application/json"},
            json.dumps({"status": "0", "message": "No transactions found", "result": []}),
        )

    responses.add_callback(responses.GET, ETH_URL, callback=_poly_cb)

    poly_client = EtherscanClient(_ds_cfg(chain_id=137), data_dir=tmp_path, retry_wait_s=0.0)
    bundle = poly_client.fetch_case(TARGET_ADDR, limit=50)

    assert bundle.case_id == f"evm137-{TARGET_ADDR[2:10]}"
    assert bundle.evm_chain_id == 137
    assert bundle.evm_network == "Polygon PoS（免費層支援）"
    symbols = {tx.asset_symbol for tx in bundle.transactions if isinstance(tx, EvmTransfer)}
    assert symbols == {"POL", "USDC.e"}
    assert all(
        tx.provenance.source_api.startswith("etherscan_v2:chain137:") for tx in bundle.transactions
    )

    # Fresh wallet detector catches 12,000 USDC.e on Polygon, and does NOT misclassify 5 POL alone as 5 ETH!
    pol_only_bundle = bundle.model_copy(
        update={
            "transactions": [
                tx
                for tx in bundle.transactions
                if isinstance(tx, EvmTransfer) and tx.asset_symbol == "POL"
            ]
        }
    )
    assert FreshWalletThroughputDetector().detect(pol_only_bundle, DEFAULT_RULES) == []
    fresh_hits = FreshWalletThroughputDetector().detect(bundle, DEFAULT_RULES)
    assert len(fresh_hits) == 1
    assert fresh_hits[0].params["asset_group"] == "USDC.E"

    # Upstream enrichment MUST keep querying chainid=137 even if passed a default chainid=1 config!
    enriched = enrich_bundle_with_upstream_hops(
        bundle,
        _ds_cfg(chain_id=1),
        data_dir=tmp_path,
        upstream_hops=2,
        retry_wait_s=0.0,
    )
    assert all(cid == "137" for cid in seen_chain_ids)
    assert len(enriched.transactions) == 3


@responses.activate
def test_paid_tier_chain_returns_immediate_clear_chinese_error_without_retries(
    tmp_path: Path,
) -> None:
    call_count = 0

    def _bsc_paid_cb(_request: Any) -> tuple[int, dict[str, str], str]:
        nonlocal call_count
        call_count += 1
        return (
            200,
            {"Content-Type": "application/json"},
            json.dumps(
                {
                    "status": "0",
                    "message": "NOTOK",
                    "result": "Free API access is not supported for this chain. Please upgrade your api plan.",
                }
            ),
        )

    responses.add_callback(responses.GET, ETH_URL, callback=_bsc_paid_cb)

    bsc_client = EtherscanClient(_ds_cfg(chain_id=56), data_dir=tmp_path, retry_wait_s=0.0)
    with pytest.raises(UpstreamAPIError, match="需付費方案金鑰"):
        bsc_client.fetch_case(TARGET_ADDR, limit=20)
    # Must NOT retry non-transient paid-plan rejection!
    assert call_count == 1


def test_cross_evm_isolation_report_evidence_pack_and_ui_selector(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    prov = Provenance(
        source_api="etherscan_v2:chain42161:tokentx",
        fetched_at=T0,
        raw_ref="sha256:arb",
    )
    arb_tx = EvmTransfer(
        tx_hash="0x" + "1" * 64,
        log_index=0,
        block_time=T0,
        from_addr=PEER_ADDR,
        to_addr=TARGET_ADDR,
        asset_symbol="USDT0",
        asset_contract="0xfd086bc7cd5c481dcc9c85ebe478a1c0b69fcbb9",
        decimals=6,
        amount_raw="500000000",
        amount=Decimal("500"),
        provenance=prov,
    )
    poly_tx = arb_tx.model_copy(
        update={
            "tx_hash": "0x" + "2" * 64,
            "provenance": Provenance(
                source_api="etherscan_v2:chain137:tokentx",
                fetched_at=T0,
                raw_ref="sha256:poly",
            ),
        }
    )

    arb_bundle = CaseBundle(
        case_id="evm42161-11111111",
        chain=Chain.ETHEREUM,
        target_address=TARGET_ADDR,
        evm_chain_id=42161,
        evm_network="Arbitrum One（免費層支援）",
        transactions=[arb_tx],
        coverage=Coverage(requested=50, returned=1, complete=True, oldest=T0, newest=T0, notes=[]),
    )
    poly_prior = CaseBundle(
        case_id="evm137-22222222",
        chain=Chain.ETHEREUM,
        target_address=PEER_ADDR,
        evm_chain_id=137,
        evm_network="Polygon PoS（免費層支援）",
        transactions=[poly_tx],
        coverage=Coverage(requested=50, returned=1, complete=True, oldest=T0, newest=T0, notes=[]),
    )
    arb_prior = poly_prior.model_copy(
        update={"case_id": "evm42161-22222222", "evm_chain_id": 42161}
    )

    # Cross-chain isolation: Polygon prior bundle is NOT bridged onto Arbitrum graph,
    # whereas same-chain Arbitrum prior bundle IS bridged!
    assert (
        collect_historical_bridge_txs(arb_bundle, [poly_prior], previous_addresses=[PEER_ADDR])
        == []
    )
    assert (
        len(collect_historical_bridge_txs(arb_bundle, [arb_prior], previous_addresses=[PEER_ADDR]))
        == 1
    )

    # Legacy v1/v2 CaseBundle JSON without evm_chain_id loads cleanly and formats as chainid=1
    legacy_json = json.dumps(
        {
            "case_id": "eth-11111111",
            "chain": "ethereum",
            "target_address": TARGET_ADDR,
            "transactions": [],
            "coverage": {
                "requested": 50,
                "returned": 0,
                "complete": True,
                "oldest": None,
                "newest": None,
                "notes": [],
            },
        }
    )
    legacy_bundle = CaseBundle.model_validate_json(legacy_json)
    assert legacy_bundle.evm_chain_id is None
    assert "chainid=1" in format_chain_display(legacy_bundle)
    assert "chainid=42161" in format_chain_display(arb_bundle)

    # Report HTML & SHA-256 Evidence Pack include multi-EVM network and chainid=42161
    arb_res = PipelineResult(status="ok", bundle=arb_bundle, findings=[], risk_score=0)
    html = render_report_html(bundle=arb_bundle, findings=[], risk_score=0)
    assert "EVM 多鏈 — Arbitrum One（免費層支援） (chainid=42161)" in html

    forensics = analyze_case_forensics(arb_bundle, data_dir=tmp_path)
    pkg = build_evidence_package(arb_res, forensics)
    assert "chainid=42161" in pkg.manifest_txt
    assert "evm:42161" in pkg.transactions_csv_bytes.decode("utf-8-sig")

    crumb = format_nav_breadcrumb([arb_res], 0)
    assert "[chain:42161]" in crumb

    # UI sidebar selecting BSC (chainid=56) displays paid-plan reminder and passes ETHERSCAN_CHAIN_ID=56
    app_cfg = AppConfig(
        data_sources=_ds_cfg(1),
        llm=LLMConfig(provider="none"),
        rules=DEFAULT_RULES,
        data_dir=tmp_path,
    )
    env_42161 = build_ui_env(
        base_cfg=app_cfg,
        etherscan_api_key="user-eth-val",
        llm_provider="none",
        llm_api_key="",
        evm_chain_id=42161,
    )
    assert env_42161["ETHERSCAN_CHAIN_ID"] == "42161"

    captured_chain_ids: list[int] = []

    def _fake_run(
        _chain: Chain,
        _addr: str,
        run_cfg: AppConfig,
        **_kwargs: Any,
    ) -> PipelineResult:
        captured_chain_ids.append(run_cfg.data_sources.etherscan_chain_id)
        return arb_res

    monkeypatch.setattr(ui_app, "load_base_config", lambda: app_cfg)
    monkeypatch.setattr(ui_app, "run_investigation", _fake_run)

    fake_st = _FakeStreamlit(
        chain_choice="Ethereum",
        address_input=TARGET_ADDR,
        etherscan_key_input="user-eth-val",
        clicked_buttons={"執行鏈上金流分析"},
    )
    fake_st.session_state["selected_evm_network_label"] = (
        "BNB Smart Chain（需付費方案金鑰） [chainid=56]"
    )
    monkeypatch.setattr(ui_app, "st", fake_st)
    ui_app.main()

    assert captured_chain_ids == [56]
    assert any("需付費方案 API Key" in cap for cap in fake_st.captions)
    assert any("Arbitrum One" in cap for cap in fake_st.captions)


@responses.activate
def test_sort_asc_inception_window_bypasses_post_hoc_spam_and_upstream_future_noise(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify sort_order='asc' captures true genesis flows (e.g. 2022 incident onset),
    does NOT let later ERC-20 spam evict earliest native ETH transfers during truncation,
    and filters out upstream transfers occurring after peer paid target.
    """
    t_2022_genesis = datetime(2022, 3, 23, 13, 16, 0, tzinfo=UTC)
    t_2022_split1 = t_2022_genesis + timedelta(hours=1)
    t_2022_split2 = t_2022_genesis + timedelta(hours=2)
    t_2026_spam = datetime(2026, 10, 1, 0, 0, 0, tzinfo=UTC)

    def _asc_eth_cb(request: Any) -> tuple[int, dict[str, str], str]:
        q = {k: v[0] for k, v in parse_qs(urlparse(str(request.url)).query).items()}
        assert q.get("sort") == "asc"
        addr = q.get("address", "").lower()
        action = q.get("action", "")

        if addr == TARGET_ADDR and action == "txlist":
            return (
                200,
                {"Content-Type": "application/json"},
                json.dumps(
                    {
                        "status": "1",
                        "message": "OK",
                        "result": [
                            {
                                "hash": "0x" + "1" * 64,
                                "from": PEER_ADDR,
                                "to": TARGET_ADDR,
                                "value": "173600000000000000000000",  # 173,600 ETH genesis inflow
                                "timeStamp": str(int(t_2022_genesis.timestamp())),
                            },
                            {
                                "hash": "0x" + "2" * 64,
                                "from": TARGET_ADDR,
                                "to": UPSTREAM_ADDR,
                                "value": "50000000000000000000000",  # 50,000 ETH split
                                "timeStamp": str(int(t_2022_split1.timestamp())),
                            },
                        ],
                    }
                ),
            )
        if addr == TARGET_ADDR and action == "tokentx":
            # 1 real 2022 USDC transfer + 2 post-hoc 2026 spam ERC-20 transfers!
            return (
                200,
                {"Content-Type": "application/json"},
                json.dumps(
                    {
                        "status": "1",
                        "message": "OK",
                        "result": [
                            {
                                "hash": "0x" + "3" * 64,
                                "logIndex": "0",
                                "from": PEER_ADDR,
                                "to": TARGET_ADDR,
                                "value": "25500000000000",  # 25,500,000 USDC in 2022
                                "tokenDecimal": "6",
                                "tokenSymbol": "USDC",
                                "contractAddress": "0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48",
                                "timeStamp": str(int(t_2022_split2.timestamp())),
                            },
                            {
                                "hash": "0x" + "8" * 64,
                                "logIndex": "0",
                                "from": UPSTREAM_ADDR,
                                "to": TARGET_ADDR,
                                "value": "999000000",
                                "tokenDecimal": "6",
                                "tokenSymbol": "SPAM2026",
                                "contractAddress": "0x" + "9" * 40,
                                "timeStamp": str(int(t_2026_spam.timestamp())),
                            },
                        ],
                    }
                ),
            )
        if addr == PEER_ADDR and action == "txlist":
            # 1 upstream funding before t_2022_genesis (kept) + 1 future 2026 tx (must be excluded!)
            return (
                200,
                {"Content-Type": "application/json"},
                json.dumps(
                    {
                        "status": "1",
                        "message": "OK",
                        "result": [
                            {
                                "hash": "0x" + "4" * 64,
                                "from": UPSTREAM_ADDR,
                                "to": PEER_ADDR,
                                "value": "10000000000000000000",
                                "timeStamp": str(
                                    int((t_2022_genesis - timedelta(minutes=30)).timestamp())
                                ),
                            },
                            {
                                "hash": "0x" + "9" * 64,
                                "from": UPSTREAM_ADDR,
                                "to": PEER_ADDR,
                                "value": "10000000000000000000",
                                "timeStamp": str(int(t_2026_spam.timestamp())),
                            },
                        ],
                    }
                ),
            )
        return (
            200,
            {"Content-Type": "application/json"},
            json.dumps({"status": "0", "message": "No transactions found", "result": []}),
        )

    responses.add_callback(responses.GET, ETH_URL, callback=_asc_eth_cb)

    # With limit=3 and sort_order='asc', the 2026 spam ERC-20 MUST be dropped while all 3 2022 txs stay!
    bundle = ingest_address(
        Chain.ETHEREUM,
        TARGET_ADDR,
        _ds_cfg(1),
        data_dir=tmp_path,
        limit=3,
        retry_wait_s=0.0,
        upstream_hops=2,
        sort_order="asc",
    )
    assert bundle.case_id.endswith("-asc")
    assert bundle.coverage.first_seen_utc == t_2022_genesis
    assert any(n.startswith("window_order=asc") for n in bundle.coverage.notes)
    hashes = {t.tx_hash for t in bundle.transactions}
    assert {"0x" + "1" * 64, "0x" + "2" * 64, "0x" + "3" * 64, "0x" + "4" * 64} == hashes
    assert "0x" + "8" * 64 not in hashes
    assert "0x" + "9" * 64 not in hashes

    # FreshWalletThroughputDetector immediately fires (+45) on the 2022 inception window!
    fresh = FreshWalletThroughputDetector().detect(bundle, DEFAULT_RULES)
    assert len(fresh) == 1
    assert fresh[0].score_contribution == 45

    # Bitcoin bounded sort_order='asc' scan
    btc_addr = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"
    responses.add(
        responses.GET,
        f"https://blockstream.info/api/address/{btc_addr}/txs",
        json=[
            {
                "txid": "b" * 64,
                "status": {"confirmed": True, "block_time": int(t_2026_spam.timestamp())},
                "vin": [{"prevout": {"scriptpubkey_address": btc_addr, "value": 1000}}],
                "vout": [{"scriptpubkey_address": btc_addr, "value": 900}],
            },
            {
                "txid": "a" * 64,
                "status": {"confirmed": True, "block_time": int(t_2022_genesis.timestamp())},
                "vin": [{"prevout": {"scriptpubkey_address": btc_addr, "value": 500000}}],
                "vout": [{"scriptpubkey_address": btc_addr, "value": 490000}],
            },
        ],
        status=200,
    )
    btc_asc = BlockstreamClient(_ds_cfg(1), data_dir=tmp_path, retry_wait_s=0.0).fetch_case(
        btc_addr,
        limit=1,
        sort_order="asc",
    )
    assert btc_asc.case_id.endswith("-asc")
    assert [t.tx_hash for t in btc_asc.transactions] == ["a" * 64]
    assert btc_asc.coverage.first_seen_utc == t_2022_genesis

    # UI sidebar forwards sort_order='asc' and renders the asc info banner
    app_cfg = AppConfig(
        data_sources=_ds_cfg(1),
        llm=LLMConfig(provider="none"),
        rules=DEFAULT_RULES,
        data_dir=tmp_path,
    )
    asc_res = PipelineResult(status="ok", bundle=bundle, findings=fresh, risk_score=45)
    seen_sort: list[str] = []

    def _fake_run_asc(
        _chain: Chain,
        _addr: str,
        _cfg: AppConfig,
        *,
        sort_order: str = "desc",
        **_kw: Any,
    ) -> PipelineResult:
        seen_sort.append(sort_order)
        return asc_res

    monkeypatch.setattr(ui_app, "load_base_config", lambda: app_cfg)
    monkeypatch.setattr(ui_app, "run_investigation", _fake_run_asc)

    fake_st = _FakeStreamlit(
        chain_choice="Ethereum",
        address_input=TARGET_ADDR,
        etherscan_key_input="user-eth-val",
        clicked_buttons={"執行鏈上金流分析"},
    )
    fake_st.session_state["selected_sort_order_label"] = (
        "首筆／案發初期視窗（由舊到新，查歷史事件／避開事後空投）"
    )
    monkeypatch.setattr(ui_app, "st", fake_st)
    ui_app.main()

    assert seen_sort == ["asc"]
    assert any("首筆／案發初期交易視窗" in info for info in fake_st.infos)
