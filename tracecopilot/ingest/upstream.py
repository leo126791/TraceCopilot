"""Bounded multi-hop upstream transaction ingestion for taint tracing (2..3 hops).

Traces the largest inbound funding counterparties of ``bundle.target_address`` up to
``upstream_hops`` layers while strictly bounding API requests to respect free-tier
rate limits (Etherscan V2 / Blockstream Esplora).
"""

from __future__ import annotations

from collections import defaultdict
from datetime import datetime
from decimal import Decimal
from pathlib import Path
from typing import Literal

from tracecopilot.config import DataSourceConfig
from tracecopilot.domain import BtcTransaction, CaseBundle, Chain, EvmTransfer, TransactionRecord
from tracecopilot.ingest.addresses import validate_address
from tracecopilot.ingest.blockstream import BlockstreamClient
from tracecopilot.ingest.errors import IngestError, InvalidAddressError
from tracecopilot.ingest.etherscan import EtherscanClient


def _norm_key(address: str) -> str:
    stripped = address.strip()
    if stripped.lower().startswith(("0x", "bc1")):
        return stripped.lower()
    return stripped


def _rank_inbound_senders(
    transactions: list[TransactionRecord],
    recipient_norms: set[str],
    already_visited: set[str],
    chain: Chain,
    top_k: int,
) -> list[str]:
    """Select up to ``top_k`` unvisited upstream sender addresses ranked by inbound volume."""
    volume_by_norm: dict[str, Decimal] = defaultdict(lambda: Decimal(0))
    display_by_norm: dict[str, str] = {}

    for tx in transactions:
        if isinstance(tx, EvmTransfer):
            if tx.to_addr is None or tx.amount <= Decimal(0):
                continue
            to_norm = _norm_key(tx.to_addr)
            from_norm = _norm_key(tx.from_addr)
            if to_norm in recipient_norms and from_norm not in already_visited:
                volume_by_norm[from_norm] += tx.amount
                display_by_norm.setdefault(from_norm, tx.from_addr)
        elif isinstance(tx, BtcTransaction):
            receives = any(
                leg.address is not None and _norm_key(leg.address) in recipient_norms
                for leg in tx.outputs
            )
            if not receives:
                continue
            for leg in tx.inputs:
                if leg.address is None or leg.value_sat <= 0:
                    continue
                in_norm = _norm_key(leg.address)
                if in_norm not in already_visited and in_norm not in recipient_norms:
                    volume_by_norm[in_norm] += Decimal(leg.value_sat)
                    display_by_norm.setdefault(in_norm, leg.address)

    ranked = sorted(volume_by_norm.items(), key=lambda kv: (-kv[1], kv[0]))
    selected: list[str] = []
    for norm_addr, _vol in ranked:
        raw_addr = display_by_norm[norm_addr]
        try:
            canonical = validate_address(chain, raw_addr)
        except InvalidAddressError:
            continue
        selected.append(canonical)
        if len(selected) >= top_k:
            break
    return selected


def _latest_outbound_time_from_peer(
    transactions: list[TransactionRecord],
    peer_norm: str,
    recipient_norms: set[str],
) -> datetime | None:
    """Return latest timestamp at which ``peer_norm`` funded ``recipient_norms``."""
    times: list[datetime] = []
    for tx in transactions:
        if tx.block_time is None:
            continue
        if isinstance(tx, EvmTransfer):
            if (
                tx.to_addr is not None
                and _norm_key(tx.from_addr) == peer_norm
                and _norm_key(tx.to_addr) in recipient_norms
            ):
                times.append(tx.block_time)
        elif isinstance(tx, BtcTransaction):
            has_peer_in = any(
                leg.address is not None and _norm_key(leg.address) == peer_norm for leg in tx.inputs
            )
            has_recip_out = any(
                leg.address is not None and _norm_key(leg.address) in recipient_norms
                for leg in tx.outputs
            )
            if has_peer_in and has_recip_out:
                times.append(tx.block_time)
    return max(times) if times else None


def enrich_bundle_with_upstream_hops(
    bundle: CaseBundle,
    cfg: DataSourceConfig,
    *,
    data_dir: Path = Path("data"),
    upstream_hops: int = 1,
    top_senders_per_hop: int = 3,
    per_hop_limit: int = 20,
    retry_wait_s: float = 0.5,
    sort_order: Literal["desc", "asc"] = "desc",
) -> CaseBundle:
    """Fetch bounded upstream funding hops (Hop 2..``upstream_hops``) into ``bundle``.

    ``upstream_hops == 1`` keeps only direct Hop-1 transactions already in ``bundle``.
    ``upstream_hops == 2`` or ``3`` traces 1 or 2 additional upstream layers backwards
    from ``target_address``'s largest inbound senders.
    """
    clamped_hops = max(1, min(3, upstream_hops))
    if clamped_hops <= 1 or not bundle.transactions:
        return bundle

    target_norm = _norm_key(bundle.target_address)
    visited: set[str] = {target_norm}
    current_frontier: set[str] = {target_norm}

    all_txs: list[TransactionRecord] = list(bundle.transactions)
    seen_evm: set[tuple[str, int | None]] = {
        (tx.tx_hash.lower(), tx.log_index) for tx in all_txs if isinstance(tx, EvmTransfer)
    }
    seen_btc: set[str] = {tx.tx_hash.lower() for tx in all_txs if isinstance(tx, BtcTransaction)}

    effective_eth_cfg = (
        cfg.model_copy(update={"etherscan_chain_id": bundle.evm_chain_id})
        if bundle.chain == Chain.ETHEREUM
        and bundle.evm_chain_id is not None
        and bundle.evm_chain_id != cfg.etherscan_chain_id
        else cfg
    )
    eth_client = (
        EtherscanClient(effective_eth_cfg, data_dir=data_dir, retry_wait_s=retry_wait_s)
        if bundle.chain == Chain.ETHEREUM
        else None
    )
    btc_client = (
        BlockstreamClient(cfg, data_dir=data_dir, retry_wait_s=retry_wait_s)
        if bundle.chain == Chain.BITCOIN
        else None
    )

    inspected_peers: list[str] = []
    upstream_added = 0
    partial_errors = 0

    for hop_idx in range(2, clamped_hops + 1):
        per_layer_k = top_senders_per_hop if hop_idx == 2 else max(1, top_senders_per_hop - 1)
        candidates = _rank_inbound_senders(
            all_txs,
            current_frontier,
            visited,
            bundle.chain,
            top_k=per_layer_k,
        )
        if not candidates:
            break

        next_frontier: set[str] = set()
        for peer_addr in candidates:
            peer_norm = _norm_key(peer_addr)
            visited.add(peer_norm)
            peer_cutoff_time = _latest_outbound_time_from_peer(
                all_txs,
                peer_norm,
                current_frontier,
            )
            try:
                if eth_client is not None:
                    peer_bundle = eth_client.fetch_case(
                        peer_addr,
                        limit=per_hop_limit,
                        sort_order=sort_order,
                    )
                elif btc_client is not None:
                    peer_bundle = btc_client.fetch_case(
                        peer_addr,
                        limit=per_hop_limit,
                        sort_order=sort_order,
                    )
                else:
                    continue
            except IngestError:
                partial_errors += 1
                continue

            inspected_peers.append(peer_addr)
            next_frontier.add(peer_norm)

            # Retain only inbound transfers funding peer_addr that did not occur AFTER peer paid downstream.
            for p_tx in peer_bundle.transactions:
                if (
                    peer_cutoff_time is not None
                    and p_tx.block_time is not None
                    and p_tx.block_time > peer_cutoff_time
                ):
                    continue
                if isinstance(p_tx, EvmTransfer):
                    if p_tx.to_addr is None or _norm_key(p_tx.to_addr) != peer_norm:
                        continue
                    evm_key = (p_tx.tx_hash.lower(), p_tx.log_index)
                    if evm_key not in seen_evm:
                        seen_evm.add(evm_key)
                        all_txs.append(p_tx)
                        upstream_added += 1
                elif isinstance(p_tx, BtcTransaction):
                    funds_peer = any(
                        leg.address is not None and _norm_key(leg.address) == peer_norm
                        for leg in p_tx.outputs
                    )
                    if not funds_peer:
                        continue
                    btc_key = p_tx.tx_hash.lower()
                    if btc_key not in seen_btc:
                        seen_btc.add(btc_key)
                        all_txs.append(p_tx)
                        upstream_added += 1

        current_frontier = next_frontier
        if not current_frontier:
            break

    if not inspected_peers and partial_errors == 0:
        return bundle

    new_notes = list(bundle.coverage.notes)
    new_notes.append(
        f"upstream taint trace: max_hops={clamped_hops}, inspected={len(inspected_peers)} upstream address(es), added={upstream_added} upstream transfer(s)"
    )
    if partial_errors > 0:
        new_notes.append(
            f"upstream taint trace: {partial_errors} upstream lookup(s) skipped due to API limit/error"
        )

    updated_cov = bundle.coverage.model_copy(
        update={
            "returned": len(all_txs),
            "notes": new_notes,
        }
    )
    return bundle.model_copy(update={"transactions": all_txs, "coverage": updated_cov})
