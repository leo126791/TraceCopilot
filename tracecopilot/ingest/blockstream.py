"""Blockstream Esplora ingestion client (Bitcoin mainnet UTXO transactions)."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal

from tracecopilot.config import DataSourceConfig
from tracecopilot.domain import BtcLeg, BtcTransaction, CaseBundle, Chain, Coverage, Provenance
from tracecopilot.ingest.addresses import validate_btc_address
from tracecopilot.ingest.errors import IngestError, UpstreamAPIError
from tracecopilot.ingest.http import RetryingHttpClient, save_raw_payload

_CONFIRMED_PAGE_SIZE = 25


def _validate_tx_list(payload: Any) -> list[dict[str, Any]]:
    if not isinstance(payload, list):
        msg = "Unexpected Blockstream Esplora response shape (expected JSON list)."
        raise UpstreamAPIError(msg)
    return [item for item in payload if isinstance(item, dict)]


def _normalize_btc_tx(item: dict[str, Any], provenance: Provenance) -> BtcTransaction:
    tx_hash = str(item["txid"]).strip().lower()
    raw_status = item.get("status")
    status: dict[str, Any] = raw_status if isinstance(raw_status, dict) else {}
    confirmed = bool(status.get("confirmed", False))
    raw_block_time = status.get("block_time")
    block_time = (
        datetime.fromtimestamp(int(raw_block_time), tz=UTC)
        if confirmed and raw_block_time is not None
        else None
    )

    inputs: list[BtcLeg] = []
    for idx, vin in enumerate(item.get("vin") or []):
        if not isinstance(vin, dict):
            continue
        raw_prevout = vin.get("prevout")
        prevout: dict[str, Any] = raw_prevout if isinstance(raw_prevout, dict) else {}
        addr_raw = prevout.get("scriptpubkey_address")
        addr = str(addr_raw).strip() if addr_raw else None
        val_sat = int(prevout.get("value") or 0)
        inputs.append(BtcLeg(index=idx, address=addr, value_sat=val_sat))

    outputs: list[BtcLeg] = []
    for idx, vout in enumerate(item.get("vout") or []):
        if not isinstance(vout, dict):
            continue
        addr_raw = vout.get("scriptpubkey_address")
        addr = str(addr_raw).strip() if addr_raw else None
        val_sat = int(vout.get("value") or 0)
        outputs.append(BtcLeg(index=idx, address=addr, value_sat=val_sat))

    return BtcTransaction(
        tx_hash=tx_hash,
        confirmed=confirmed,
        block_time=block_time,
        inputs=inputs,
        outputs=outputs,
        provenance=provenance,
    )


class BlockstreamClient:
    """Blockstream Esplora client preserving full multi-input/multi-output UTXO structure."""

    def __init__(
        self,
        cfg: DataSourceConfig,
        *,
        data_dir: Path = Path("data"),
        http_client: RetryingHttpClient | None = None,
        retry_wait_s: float = 0.5,
    ) -> None:
        self._cfg = cfg
        self._data_dir = data_dir
        self._http = (
            http_client
            if http_client is not None
            else RetryingHttpClient(
                rps=cfg.blockstream_rps,
                timeout_s=cfg.http_timeout_s,
                max_retries=cfg.http_max_retries,
                retry_wait_s=retry_wait_s,
            )
        )

    def fetch_case(
        self,
        address: str,
        *,
        limit: int = 25,
        fetch_all: bool = False,
        filter_zero_value: bool = True,
        case_id: str | None = None,
        sort_order: Literal["desc", "asc"] = "desc",
    ) -> CaseBundle:
        """Fetch Bitcoin transactions (newest ``desc`` or bounded earliest ``asc`` scan)."""
        canonical_addr = validate_btc_address(address)
        base_url = self._cfg.blockstream_base_url.rstrip("/")
        source_api = "blockstream_esplora:address_txs"
        effective_limit = 5000 if fetch_all else limit

        notes: list[str] = []
        if fetch_all:
            notes.append("fetch_all=true（完整歷史分頁擷取，單次安全上限 5000 筆）")
        if sort_order == "asc":
            notes.append("window_order=asc（首筆／案發初期交易視窗，由舊到新擷取）")
        complete = True
        pagination_failed = False
        by_hash: dict[str, BtcTransaction] = {}
        scan_budget = (
            max(effective_limit * 6, 150)
            if (sort_order == "asc" and not fetch_all)
            else effective_limit
        )

        first_url = f"{base_url}/address/{canonical_addr}/txs"
        first_rows: list[dict[str, Any]] = self._http.get_json(
            first_url,
            validate_json=_validate_tx_list,
        )
        raw_ref, fetched_at = save_raw_payload(self._data_dir, source_api, first_rows)
        first_prov = Provenance(source_api=source_api, fetched_at=fetched_at, raw_ref=raw_ref)

        confirmed_on_page = 0
        last_confirmed_txid: str | None = None
        for row in first_rows:
            tx = _normalize_btc_tx(row, first_prov)
            if tx.tx_hash not in by_hash:
                by_hash[tx.tx_hash] = tx
            if tx.confirmed:
                confirmed_on_page += 1
                last_confirmed_txid = tx.tx_hash

        # Paginate confirmed chain pages when more items are requested and page was full.
        while (
            len(by_hash) < scan_budget
            and confirmed_on_page >= _CONFIRMED_PAGE_SIZE
            and last_confirmed_txid is not None
        ):
            page_url = f"{base_url}/address/{canonical_addr}/txs/chain/{last_confirmed_txid}"
            try:
                page_rows: list[dict[str, Any]] = self._http.get_json(
                    page_url,
                    validate_json=_validate_tx_list,
                )
            except IngestError as exc:
                pagination_failed = True
                complete = False
                notes.append(f"partial data: pagination stopped ({type(exc).__name__})")
                break

            if not page_rows:
                confirmed_on_page = 0
                break

            page_ref, page_fetched = save_raw_payload(
                self._data_dir,
                "blockstream_esplora:address_txs_chain",
                page_rows,
            )
            page_prov = Provenance(
                source_api="blockstream_esplora:address_txs_chain",
                fetched_at=page_fetched,
                raw_ref=page_ref,
            )
            confirmed_on_page = 0
            for row in page_rows:
                tx = _normalize_btc_tx(row, page_prov)
                if tx.tx_hash not in by_hash:
                    by_hash[tx.tx_hash] = tx
                if tx.confirmed:
                    confirmed_on_page += 1
                    last_confirmed_txid = tx.tx_hash

        reached_genesis = (not pagination_failed) and (confirmed_on_page < _CONFIRMED_PAGE_SIZE)
        ordered = list(by_hash.values())
        if filter_zero_value:
            nonzero_btc = [t for t in ordered if sum(leg.value_sat for leg in t.outputs) > 0]
            zero_btc_count = len(ordered) - len(nonzero_btc)
            if zero_btc_count > 0:
                notes.append(f"filtered {zero_btc_count} zero-value transaction(s)")
            ordered = nonzero_btc

        if sort_order == "asc":
            if not reached_genesis:
                complete = False
                notes.append(
                    f"blockstream esplora lacks native sort=asc; bounded scan inspected newest {len(ordered)} tx(s)"
                )
            ordered.sort(
                key=lambda t: (
                    1 if not t.confirmed else 0,
                    t.block_time.timestamp() if t.block_time is not None else float("inf"),
                    t.tx_hash,
                ),
                reverse=False,
            )
            earliest_btc = next((t.block_time for t in ordered if t.block_time is not None), None)
            if len(ordered) > effective_limit:
                ordered = ordered[:effective_limit]
                complete = False
                notes.append(f"earliest transactions truncated to limit={effective_limit}")
            ordered.sort(
                key=lambda t: (
                    1 if not t.confirmed else 0,
                    t.block_time.timestamp() if t.block_time is not None else float("inf"),
                    t.tx_hash,
                ),
                reverse=True,
            )
        else:
            earliest_btc = None
            ordered.sort(
                key=lambda t: (
                    1 if not t.confirmed else 0,
                    t.block_time.timestamp() if t.block_time is not None else float("inf"),
                    t.tx_hash,
                ),
                reverse=True,
            )
            if len(ordered) > effective_limit:
                ordered = ordered[:effective_limit]
                complete = False
                notes.append(f"transactions truncated to limit={effective_limit}")
            elif confirmed_on_page >= _CONFIRMED_PAGE_SIZE and len(by_hash) >= effective_limit:
                complete = False
                notes.append("additional confirmed history pages may exist")

        unconfirmed_count = sum(1 for t in ordered if not t.confirmed)
        if unconfirmed_count > 0:
            notes.append(f"includes {unconfirmed_count} unconfirmed mempool transaction(s)")

        times = [t.block_time for t in ordered if t.block_time is not None]
        oldest_time = min(times) if times else None
        newest_time = max(times) if times else None
        first_seen_utc = (
            (earliest_btc or oldest_time)
            if (sort_order == "asc" and reached_genesis)
            else (oldest_time if complete else None)
        )
        default_case_id = (
            f"btc-{canonical_addr[:10]}"
            if sort_order == "desc"
            else f"btc-{canonical_addr[:10]}-asc"
        )
        reported_requested = len(ordered) if (fetch_all and complete) else effective_limit
        return CaseBundle(
            case_id=case_id or default_case_id,
            chain=Chain.BITCOIN,
            target_address=canonical_addr,
            transactions=list(ordered),
            coverage=Coverage(
                requested=reported_requested,
                returned=len(ordered),
                complete=complete,
                oldest=oldest_time,
                newest=newest_time,
                first_seen_utc=first_seen_utc,
                notes=notes,
            ),
        )
