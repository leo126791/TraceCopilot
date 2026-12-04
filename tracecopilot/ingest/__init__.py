"""Blockchain data ingestion (Etherscan V2, Blockstream Esplora) and normalization."""

from __future__ import annotations

from pathlib import Path
from typing import Literal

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
from tracecopilot.ingest.etherscan import (
    MAX_FETCH_ALL_RECORDS,
    EtherscanClient,
    EvmChainProbeHit,
    probe_evm_multichain_activity,
)
from tracecopilot.ingest.http import RetryingHttpClient, TokenBucketRateLimiter
from tracecopilot.ingest.upstream import enrich_bundle_with_upstream_hops


def ingest_address(
    chain: Chain,
    address: str,
    cfg: DataSourceConfig,
    *,
    data_dir: Path = Path("data"),
    limit: int = 50,
    fetch_all: bool = False,
    filter_zero_value: bool = True,
    case_id: str | None = None,
    retry_wait_s: float = 0.5,
    lookup_first_seen: bool = False,
    upstream_hops: int = 1,
    sort_order: Literal["desc", "asc"] = "desc",
) -> CaseBundle:
    """Dispatch ingestion for an Ethereum or Bitcoin address (with optional upstream hops)."""
    if chain == Chain.ETHEREUM:
        eth_client = EtherscanClient(cfg, data_dir=data_dir, retry_wait_s=retry_wait_s)
        bundle = eth_client.fetch_case(
            address,
            limit=limit,
            fetch_all=fetch_all,
            filter_zero_value=filter_zero_value,
            case_id=case_id,
            lookup_first_seen=lookup_first_seen,
            sort_order=sort_order,
        )
    else:
        btc_client = BlockstreamClient(cfg, data_dir=data_dir, retry_wait_s=retry_wait_s)
        bundle = btc_client.fetch_case(
            address,
            limit=limit,
            fetch_all=fetch_all,
            filter_zero_value=filter_zero_value,
            case_id=case_id,
            sort_order=sort_order,
        )

    if upstream_hops > 1:
        bundle = enrich_bundle_with_upstream_hops(
            bundle,
            cfg,
            data_dir=data_dir,
            upstream_hops=upstream_hops,
            retry_wait_s=retry_wait_s,
            sort_order=sort_order,
        )
    return bundle


__all__ = [
    "MAX_FETCH_ALL_RECORDS",
    "BlockstreamClient",
    "EtherscanClient",
    "EvmChainProbeHit",
    "IngestError",
    "InvalidAddressError",
    "QuotaExhaustedError",
    "RateLimitError",
    "RetryingHttpClient",
    "TokenBucketRateLimiter",
    "UpstreamAPIError",
    "enrich_bundle_with_upstream_hops",
    "format_eth_checksum",
    "ingest_address",
    "normalize_eth_address",
    "probe_evm_multichain_activity",
    "validate_address",
    "validate_btc_address",
]
