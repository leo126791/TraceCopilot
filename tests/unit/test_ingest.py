"""Unit tests for address validation, rate limiting, Etherscan V2, and Blockstream Esplora."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from decimal import Decimal
from pathlib import Path

import pytest
import responses
from pydantic import SecretStr

from tracecopilot.config import ConfigError, DataSourceConfig
from tracecopilot.domain import BtcTransaction, Chain, EvmTransfer
from tracecopilot.ingest import (
    BlockstreamClient,
    EtherscanClient,
    InvalidAddressError,
    QuotaExhaustedError,
    RateLimitError,
    TokenBucketRateLimiter,
    UpstreamAPIError,
    format_eth_checksum,
    ingest_address,
    normalize_eth_address,
    validate_address,
    validate_btc_address,
)

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures"
ETH_ADDR_CHECKSUM = "0xdAC17F958D2ee523a2206206994597C13D831ec7"
ETH_ADDR_LOWER = ETH_ADDR_CHECKSUM.lower()
BTC_SEGWIT = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"
BTC_TAPROOT = "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0"
BTC_P2PKH = "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa"
BTC_P2SH = "3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy"
ETH_URL = "https://api.etherscan.io/v2/api"
BTC_URL = "https://blockstream.info/api"


def _fixture(name: str) -> object:
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))


def _ds_config(*, with_eth_key: bool = True, max_retries: int = 2) -> DataSourceConfig:
    return DataSourceConfig(
        etherscan_api_key=SecretStr("dummy-eth-api-key") if with_eth_key else None,
        etherscan_base_url=ETH_URL,
        etherscan_chain_id=1,
        etherscan_rps=100.0,
        blockstream_base_url=BTC_URL,
        blockstream_rps=100.0,
        http_timeout_s=5.0,
        http_max_retries=max_retries,
    )


# ---- 1. Address Validation ----


def test_eth_address_validation_and_checksum() -> None:
    assert normalize_eth_address(ETH_ADDR_CHECKSUM) == ETH_ADDR_LOWER
    assert normalize_eth_address(ETH_ADDR_LOWER) == ETH_ADDR_LOWER
    assert normalize_eth_address(ETH_ADDR_LOWER.upper().replace("0X", "0x")) == ETH_ADDR_LOWER
    assert format_eth_checksum(ETH_ADDR_LOWER) == ETH_ADDR_CHECKSUM
    assert validate_address(Chain.ETHEREUM, ETH_ADDR_CHECKSUM) == ETH_ADDR_LOWER


@pytest.mark.parametrize(
    "bad_eth",
    [
        "",
        "not-an-address",
        "0x1234",
        # Mixed-case with intentionally corrupted EIP-55 checksum (first 'd' flipped to 'D').
        "0xDAC17F958D2ee523a2206206994597C13D831ec7",
        "TNPeeaaFB7K9cmo4uQpcU32zGK8G1NYqeL",  # Tron (out of MVP scope)
    ],
)
def test_eth_address_rejects_invalid_and_bad_checksum(bad_eth: str) -> None:
    with pytest.raises(InvalidAddressError):
        normalize_eth_address(bad_eth)


@pytest.mark.parametrize(
    ("raw_btc", "expected"),
    [
        (BTC_P2PKH, BTC_P2PKH),
        (BTC_P2SH, BTC_P2SH),
        (BTC_SEGWIT, BTC_SEGWIT),
        (BTC_SEGWIT.upper(), BTC_SEGWIT),
        (BTC_TAPROOT, BTC_TAPROOT),
    ],
)
def test_btc_address_validation_mainnet_formats(raw_btc: str, expected: str) -> None:
    assert validate_btc_address(raw_btc) == expected
    assert validate_address(Chain.BITCOIN, raw_btc) == expected


@pytest.mark.parametrize(
    "bad_btc",
    [
        "",
        "not-a-btc-address",
        "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNb",  # bad Base58Check
        "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t5",  # bad Bech32 checksum
        "Bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4",  # mixed-case Bech32
        "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx",  # testnet Bech32
        "mipcBbFg9gMiCh81Kj8tqqdgoZub1ZJRfn",  # testnet Base58
    ],
)
def test_btc_address_rejects_invalid_and_testnet(bad_btc: str) -> None:
    with pytest.raises(InvalidAddressError):
        validate_btc_address(bad_btc)


# ---- 2. Rate Limiter ----


def test_token_bucket_rate_limiter_enforces_spacing() -> None:
    now = [0.0]
    slept: list[float] = []

    def fake_clock() -> float:
        return now[0]

    def fake_sleep(seconds: float) -> None:
        slept.append(seconds)
        now[0] += seconds

    limiter = TokenBucketRateLimiter(rps=2.0, clock=fake_clock, sleeper=fake_sleep)
    limiter.acquire()  # immediate (initial token)
    limiter.acquire()  # must wait 0.5s
    limiter.acquire()  # must wait 0.5s
    assert slept == [pytest.approx(0.5), pytest.approx(0.5)]


# ---- 3. Etherscan V2 ----


@responses.activate
def test_etherscan_merges_txlist_tokentx_sanitizes_and_filters_zero_value(tmp_path: Path) -> None:
    responses.add(
        responses.GET,
        ETH_URL,
        json=_fixture("etherscan_txlist_page1.json"),
        match=[
            responses.matchers.query_param_matcher(
                {
                    "chainid": "1",
                    "module": "account",
                    "action": "txlist",
                    "address": ETH_ADDR_LOWER,
                    "page": "1",
                    "offset": "20",
                    "sort": "desc",
                    "apikey": "dummy-eth-api-key",
                }
            )
        ],
    )
    responses.add(
        responses.GET,
        ETH_URL,
        json=_fixture("etherscan_tokentx_page1.json"),
        match=[
            responses.matchers.query_param_matcher(
                {
                    "chainid": "1",
                    "module": "account",
                    "action": "tokentx",
                    "address": ETH_ADDR_LOWER,
                    "page": "1",
                    "offset": "20",
                    "sort": "desc",
                    "apikey": "dummy-eth-api-key",
                }
            )
        ],
    )

    client = EtherscanClient(_ds_config(), data_dir=tmp_path, retry_wait_s=0.0)
    bundle = client.fetch_case(ETH_ADDR_CHECKSUM, limit=20)

    assert bundle.chain == Chain.ETHEREUM
    assert bundle.target_address == ETH_ADDR_LOWER
    # 2 native (1 zero-value filtered) + 3 ERC-20 (1 zero-value filtered) = 3 transfers.
    assert len(bundle.transactions) == 3
    assert bundle.coverage.complete is True
    assert any("zero-value" in note for note in bundle.coverage.notes)

    transfers = [t for t in bundle.transactions if isinstance(t, EvmTransfer)]
    # Same tx_hash 0xaaaa... has 3 distinct (tx_hash, log_index) records preserved.
    assert {(t.tx_hash, t.log_index) for t in transfers} == {
        ("0x" + "a" * 64, None),
        ("0x" + "a" * 64, 3),
        ("0x" + "a" * 64, 7),
    }
    by_log = {t.log_index: t for t in transfers}
    assert by_log[None].amount == Decimal("1.5")
    assert by_log[None].asset_symbol == "ETH"
    assert by_log[3].amount == Decimal("2.5")
    assert by_log[3].asset_symbol == "USDT"
    assert by_log[7].amount == Decimal("5")
    assert by_log[7].asset_symbol == "<invalid-token-name>"
    assert by_log[3].block_time == datetime.fromtimestamp(1763121660, tz=UTC)
    assert by_log[3].provenance.raw_ref.startswith("sha256:")
    # Raw JSON files saved under gitignored data_dir/raw without leaking API key.
    raw_files = list((tmp_path / "raw").glob("*.json"))
    assert len(raw_files) == 2
    assert "dummy-eth-api-key" not in by_log[3].provenance.raw_ref


@responses.activate
def test_etherscan_status_zero_disambiguation_empty_ratelimit_and_quota(tmp_path: Path) -> None:
    # 1. Empty account (status="0", message="No transactions found") -> NOT an error.
    responses.add(responses.GET, ETH_URL, json=_fixture("etherscan_empty.json"))
    responses.add(responses.GET, ETH_URL, json=_fixture("etherscan_empty.json"))
    client = EtherscanClient(_ds_config(), data_dir=tmp_path, retry_wait_s=0.0)
    empty_bundle = client.fetch_case(ETH_ADDR_LOWER, limit=20)
    assert empty_bundle.transactions == []
    assert empty_bundle.coverage.complete is True

    # 2. Rate limit (status="0", NOTOK, Max rate limit) retries then succeeds.
    responses.reset()
    responses.add(responses.GET, ETH_URL, json=_fixture("etherscan_rate_limit.json"))
    responses.add(responses.GET, ETH_URL, json=_fixture("etherscan_empty.json"))
    responses.add(responses.GET, ETH_URL, json=_fixture("etherscan_empty.json"))
    retried_bundle = client.fetch_case(ETH_ADDR_LOWER, limit=20)
    assert retried_bundle.transactions == []
    assert len(responses.calls) == 3

    # 3. Persistent rate limit exhausts retries and raises RateLimitError.
    responses.reset()
    for _ in range(3):
        responses.add(responses.GET, ETH_URL, json=_fixture("etherscan_rate_limit.json"))
    with pytest.raises(RateLimitError):
        client.fetch_case(ETH_ADDR_LOWER, limit=20)

    # 4. Daily quota exhausted fails immediately with QuotaExhaustedError.
    responses.reset()
    responses.add(responses.GET, ETH_URL, json=_fixture("etherscan_quota_exhausted.json"))
    with pytest.raises(QuotaExhaustedError):
        client.fetch_case(ETH_ADDR_LOWER, limit=20)
    assert len(responses.calls) == 1

    # 5. Generic NOTOK raises UpstreamAPIError.
    responses.reset()
    responses.add(
        responses.GET,
        ETH_URL,
        json={"status": "0", "message": "NOTOK", "result": "Invalid API Key"},
    )
    with pytest.raises(UpstreamAPIError):
        client.fetch_case(ETH_ADDR_LOWER, limit=20)


@responses.activate
def test_etherscan_partial_degradation_and_truncation_and_missing_key(tmp_path: Path) -> None:
    # Missing API key fails before network call.
    no_key_client = EtherscanClient(_ds_config(with_eth_key=False), data_dir=tmp_path)
    with pytest.raises(ConfigError, match="ETHERSCAN_API_KEY"):
        no_key_client.fetch_case(ETH_ADDR_LOWER, limit=20)

    # txlist succeeds, tokentx fails with 503 after retries -> partial bundle with complete=False.
    responses.add(responses.GET, ETH_URL, json=_fixture("etherscan_txlist_page1.json"))
    for _ in range(3):
        responses.add(responses.GET, ETH_URL, status=503, body="Service Unavailable")
    client = EtherscanClient(_ds_config(), data_dir=tmp_path, retry_wait_s=0.0)
    partial = client.fetch_case(ETH_ADDR_LOWER, limit=20)
    assert len(partial.transactions) == 1
    assert partial.coverage.complete is False
    assert any("tokentx" in note for note in partial.coverage.notes)

    # Truncation when merged records exceed requested limit.
    responses.reset()
    responses.add(responses.GET, ETH_URL, json=_fixture("etherscan_txlist_page1.json"))
    responses.add(responses.GET, ETH_URL, json=_fixture("etherscan_tokentx_page1.json"))
    truncated = client.fetch_case(ETH_ADDR_LOWER, limit=2)
    assert len(truncated.transactions) == 2
    assert truncated.coverage.complete is False


# ---- 4. Blockstream Esplora ----


@responses.activate
def test_blockstream_parses_utxo_unconfirmed_and_pagination(tmp_path: Path) -> None:
    page1_url = f"{BTC_URL}/address/{BTC_SEGWIT}/txs"
    responses.add(responses.GET, page1_url, json=_fixture("blockstream_txs_page1.json"))

    client = BlockstreamClient(_ds_config(), data_dir=tmp_path, retry_wait_s=0.0)
    bundle = client.fetch_case(BTC_SEGWIT, limit=25)

    assert bundle.chain == Chain.BITCOIN
    assert bundle.target_address == BTC_SEGWIT
    assert len(bundle.transactions) == 2
    assert bundle.coverage.complete is True

    txs = [t for t in bundle.transactions if isinstance(t, BtcTransaction)]
    unconf = next(t for t in txs if not t.confirmed)
    conf = next(t for t in txs if t.confirmed)
    assert unconf.block_time is None
    assert conf.block_time == datetime.fromtimestamp(1763121660, tz=UTC)
    assert len(conf.inputs) == 2
    assert len(conf.outputs) == 3
    assert conf.outputs[0].value_sat == 120_000
    assert conf.outputs[1].address is None  # OP_RETURN leg preserved
    assert conf.outputs[1].value_sat == 0

    # Multi-page pagination: page 1 has 25 confirmed txs, fetches page 2 via last_seen_txid.
    responses.reset()
    synthetic_25 = [
        {
            "txid": f"{i:064x}",
            "status": {"confirmed": True, "block_time": 1763121660 - i * 60},
            "vin": [{"prevout": {"scriptpubkey_address": BTC_SEGWIT, "value": 50_000}}],
            "vout": [{"scriptpubkey_address": BTC_P2PKH, "value": 49_000}],
        }
        for i in range(1, 26)
    ]
    last_txid = synthetic_25[-1]["txid"]
    responses.add(responses.GET, page1_url, json=synthetic_25)
    responses.add(
        responses.GET,
        f"{BTC_URL}/address/{BTC_SEGWIT}/txs/chain/{last_txid}",
        json=_fixture("blockstream_txs_page2.json"),
    )
    paged = client.fetch_case(BTC_SEGWIT, limit=30)
    assert len(paged.transactions) == 26
    assert paged.coverage.complete is True

    # Partial failure on page 2 degrades to complete=False instead of crashing.
    responses.reset()
    responses.add(responses.GET, page1_url, json=synthetic_25)
    for _ in range(3):
        responses.add(
            responses.GET,
            f"{BTC_URL}/address/{BTC_SEGWIT}/txs/chain/{last_txid}",
            status=429,
            body="Too Many Requests",
        )
    degraded = client.fetch_case(BTC_SEGWIT, limit=30)
    assert len(degraded.transactions) == 25
    assert degraded.coverage.complete is False
    assert any("pagination" in note.lower() for note in degraded.coverage.notes)


@responses.activate
def test_blockstream_empty_upstream_error_and_dispatcher(tmp_path: Path) -> None:
    page1_url = f"{BTC_URL}/address/{BTC_SEGWIT}/txs"
    responses.add(responses.GET, page1_url, json=[])
    empty_btc = ingest_address(
        Chain.BITCOIN,
        BTC_SEGWIT,
        _ds_config(),
        data_dir=tmp_path,
        limit=25,
        retry_wait_s=0.0,
    )
    assert empty_btc.transactions == []
    assert empty_btc.coverage.complete is True

    # Upstream 500 on first page raises UpstreamAPIError after retries.
    responses.reset()
    for _ in range(3):
        responses.add(responses.GET, page1_url, status=500, body="Internal Error")
    with pytest.raises(UpstreamAPIError):
        ingest_address(
            Chain.BITCOIN,
            BTC_SEGWIT,
            _ds_config(),
            data_dir=tmp_path,
            limit=25,
            retry_wait_s=0.0,
        )

    # Dispatcher routes ETH properly as well.
    responses.reset()
    responses.add(responses.GET, ETH_URL, json=_fixture("etherscan_empty.json"))
    responses.add(responses.GET, ETH_URL, json=_fixture("etherscan_empty.json"))
    empty_eth = ingest_address(
        Chain.ETHEREUM,
        ETH_ADDR_CHECKSUM,
        _ds_config(),
        data_dir=tmp_path,
        limit=20,
        retry_wait_s=0.0,
    )
    assert empty_eth.chain == Chain.ETHEREUM
    assert empty_eth.target_address == ETH_ADDR_LOWER
