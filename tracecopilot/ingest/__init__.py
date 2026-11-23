"""Blockchain data ingestion (Etherscan V2, Blockstream Esplora) and normalization."""

from __future__ import annotations

from pathlib import Path

from tracecopilot.config import DataSourceConfig
from tracecopilot.domain import CaseBundle, Chain
from tracecopilot.ingest.addresses import (
    format_eth_checksum,
    normalize_eth_address,
    validate_address,
    validate_btc_address,
)
from tracecopilot.ingest.blockstream import BlockstreamClient
from tracecopilot.ingest.errors import (
    IngestError,
    InvalidAddressError,
    QuotaExhaustedError,
    RateLimitError,
    UpstreamAPIError,
)
from tracecopilot.ingest.etherscan import EtherscanClient
from tracecopilot.ingest.http import RetryingHttpClient, TokenBucketRateLimiter


def ingest_address(
    chain: Chain,
    address: str,
    cfg: DataSourceConfig,
    *,
    data_dir: Path = Path("data"),
    limit: int = 50,
    case_id: str | None = None,
    retry_wait_s: float = 0.5,
) -> CaseBundle:
    """Dispatch ingestion for an Ethereum or Bitcoin address."""
    if chain == Chain.ETHEREUM:
        eth_client = EtherscanClient(cfg, data_dir=data_dir, retry_wait_s=retry_wait_s)
        return eth_client.fetch_case(address, limit=limit, case_id=case_id)
    btc_client = BlockstreamClient(cfg, data_dir=data_dir, retry_wait_s=retry_wait_s)
    return btc_client.fetch_case(address, limit=limit, case_id=case_id)


__all__ = [
    "BlockstreamClient",
    "EtherscanClient",
    "IngestError",
    "InvalidAddressError",
    "QuotaExhaustedError",
    "RateLimitError",
    "RetryingHttpClient",
    "TokenBucketRateLimiter",
    "UpstreamAPIError",
    "format_eth_checksum",
    "ingest_address",
    "normalize_eth_address",
    "validate_address",
    "validate_btc_address",
]
