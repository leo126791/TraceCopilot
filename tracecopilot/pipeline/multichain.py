"""Multi-chain EVM activity quick-scan orchestration over Etherscan API V2."""

from __future__ import annotations

from collections.abc import Callable, Sequence

from tracecopilot.config import AppConfig, EvmChainSpec
from tracecopilot.ingest import EvmChainProbeHit, probe_evm_multichain_activity


def scan_evm_multichain_activity(
    address: str,
    cfg: AppConfig,
    *,
    chain_specs: Sequence[EvmChainSpec] | None = None,
    free_tier_only: bool = True,
    sample_offset: int = 5,
    retry_wait_s: float = 0.5,
    on_progress: Callable[[int, int, EvmChainSpec], None] | None = None,
) -> list[EvmChainProbeHit]:
    """Probe ``address`` across configured Etherscan V2 EVM chains with shared rate limiting."""
    return probe_evm_multichain_activity(
        address,
        cfg.data_sources,
        chain_specs=chain_specs,
        free_tier_only=free_tier_only,
        sample_offset=sample_offset,
        data_dir=cfg.data_dir,
        retry_wait_s=retry_wait_s,
        on_progress=on_progress,
    )
