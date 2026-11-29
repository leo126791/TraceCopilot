"""Etherscan API V2 ingestion client (ETH native + ERC-20 transfers)."""

from __future__ import annotations

import re
import unicodedata
from datetime import UTC, datetime
from decimal import Decimal
from pathlib import Path
from typing import Any, Literal

from tracecopilot.config import DataSourceConfig, resolve_evm_chain_spec
from tracecopilot.domain import CaseBundle, Chain, Coverage, EvmTransfer, Provenance
from tracecopilot.ingest.addresses import normalize_eth_address
from tracecopilot.ingest.errors import (
    IngestError,
    QuotaExhaustedError,
    RateLimitError,
    UpstreamAPIError,
)
from tracecopilot.ingest.http import RetryingHttpClient, save_raw_payload

_SAFE_SYMBOL_RE = re.compile(r"[A-Za-z0-9 ._\-]{1,32}")
_INVALID_ASSET_PLACEHOLDER = "<invalid-token-name>"
_PAID_PLAN_MARKERS = (
    "free api access is not supported",
    "not supported for this chain",
    "upgrade your api plan",
)
_QUOTA_MARKERS = ("daily limit", "quota", "exhausted", "free tier", "credit")
_RATE_LIMIT_MARKERS = ("rate limit", "max calls per sec")
_EMPTY_MARKERS = ("no transactions found", "no records found")


def _sanitize_asset_symbol(raw: str) -> str:
    normalized = unicodedata.normalize("NFKC", raw.strip())
    return normalized if _SAFE_SYMBOL_RE.fullmatch(normalized) else _INVALID_ASSET_PLACEHOLDER


def _parse_decimal_amount(amount_raw: str, decimals: int) -> Decimal:
    return Decimal(amount_raw) / (Decimal(10) ** decimals)


def _validate_etherscan_envelope(payload: Any) -> list[dict[str, Any]]:
    if not isinstance(payload, dict):
        msg = "Unexpected Etherscan response shape (expected JSON object)."
        raise UpstreamAPIError(msg)

    status = str(payload.get("status", ""))
    message = str(payload.get("message", ""))
    result = payload.get("result")

    if status == "1":
        if not isinstance(result, list):
            msg = "Unexpected Etherscan result shape (expected list)."
            raise UpstreamAPIError(msg)
        return [item for item in result if isinstance(item, dict)]

    # status == "0" can mean EITHER empty result OR an error (see references/data-sources.md §1).
    msg_lower = message.lower()
    if any(marker in msg_lower for marker in _EMPTY_MARKERS) or result == []:
        return []

    detail = f"{message} {result}".lower()
    if any(marker in detail for marker in _PAID_PLAN_MARKERS):
        msg = (
            "此 EVM 鏈別於 Etherscan API V2 需付費方案金鑰；"
            "免費層目前直接支援 Ethereum、Polygon PoS、Arbitrum One、Linea、Scroll、Mantle 等主網。"
        )
        raise UpstreamAPIError(msg)
    if any(marker in detail for marker in _RATE_LIMIT_MARKERS):
        msg = "Etherscan API rate limit reached."
        raise RateLimitError(msg)
    if any(marker in detail for marker in _QUOTA_MARKERS):
        msg = "資料來源額度用盡（Etherscan API）。"
        raise QuotaExhaustedError(msg)

    msg = f"Etherscan API returned error status: {message or 'NOTOK'}."
    raise UpstreamAPIError(msg)


def _normalize_native_tx(
    item: dict[str, Any],
    provenance: Provenance,
    *,
    native_symbol: str = "ETH",
    native_decimals: int = 18,
) -> EvmTransfer:
    tx_hash = str(item["hash"]).strip().lower()
    from_addr = str(item["from"]).strip().lower()
    raw_to = str(item.get("to") or "").strip().lower()
    to_addr = raw_to if raw_to else None
    amount_raw = str(item.get("value", "0")).strip() or "0"
    block_time = datetime.fromtimestamp(int(str(item["timeStamp"])), tz=UTC)
    return EvmTransfer(
        tx_hash=tx_hash,
        log_index=None,
        block_time=block_time,
        from_addr=from_addr,
        to_addr=to_addr,
        asset_symbol=_sanitize_asset_symbol(native_symbol),
        asset_contract=None,
        decimals=native_decimals,
        amount_raw=amount_raw,
        amount=_parse_decimal_amount(amount_raw, native_decimals),
        provenance=provenance,
    )


def _normalize_erc20_tx(
    item: dict[str, Any],
    provenance: Provenance,
    fallback_idx: int,
) -> EvmTransfer:
    tx_hash = str(item["hash"]).strip().lower()
    from_addr = str(item["from"]).strip().lower()
    raw_to = str(item.get("to") or "").strip().lower()
    to_addr = raw_to if raw_to else None
    raw_contract = str(item.get("contractAddress") or "").strip().lower()
    asset_contract = raw_contract if raw_contract else None
    raw_log = item.get("logIndex")
    log_index = int(str(raw_log)) if raw_log not in (None, "") else fallback_idx
    raw_decimals = str(item.get("tokenDecimal") or "0").strip()
    decimals = int(raw_decimals) if raw_decimals.isdigit() else 0
    amount_raw = str(item.get("value", "0")).strip() or "0"
    symbol = _sanitize_asset_symbol(str(item.get("tokenSymbol") or ""))
    block_time = datetime.fromtimestamp(int(str(item["timeStamp"])), tz=UTC)
    return EvmTransfer(
        tx_hash=tx_hash,
        log_index=log_index,
        block_time=block_time,
        from_addr=from_addr,
        to_addr=to_addr,
        asset_symbol=symbol,
        asset_contract=asset_contract,
        decimals=decimals,
        amount_raw=amount_raw,
        amount=_parse_decimal_amount(amount_raw, decimals),
        provenance=provenance,
    )


class EtherscanClient:
    """Etherscan API V2 client fetching and normalizing native ETH and ERC-20 transfers."""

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
                rps=cfg.etherscan_rps,
                timeout_s=cfg.http_timeout_s,
                max_retries=cfg.http_max_retries,
                retry_wait_s=retry_wait_s,
            )
        )

    def _fetch_action(
        self,
        *,
        action: str,
        address: str,
        api_key: str,
        limit: int,
        native_symbol: str = "ETH",
        native_decimals: int = 18,
        sort_order: Literal["desc", "asc"] = "desc",
    ) -> tuple[list[EvmTransfer], bool]:
        chain_id = self._cfg.etherscan_chain_id
        source_api = (
            f"etherscan_v2:{action}" if chain_id == 1 else f"etherscan_v2:chain{chain_id}:{action}"
        )
        transfers: list[EvmTransfer] = []
        complete = True
        page = 1
        page_size = min(limit, 100)

        while len(transfers) < limit:
            params: dict[str, str | int] = {
                "chainid": chain_id,
                "module": "account",
                "action": action,
                "address": address,
                "page": page,
                "offset": page_size,
                "sort": sort_order,
                "apikey": api_key,
            }
            raw_holder: list[Any] = []

            def _validate_and_capture(
                data: Any, _holder: list[Any] = raw_holder
            ) -> list[dict[str, Any]]:
                rows = _validate_etherscan_envelope(data)
                _holder.clear()
                _holder.append(data)
                return rows

            rows: list[dict[str, Any]] = self._http.get_json(
                self._cfg.etherscan_base_url,
                params=params,
                validate_json=_validate_and_capture,
            )
            raw_ref, fetched_at = save_raw_payload(
                self._data_dir,
                source_api,
                raw_holder[0] if raw_holder else rows,
            )
            prov = Provenance(source_api=source_api, fetched_at=fetched_at, raw_ref=raw_ref)

            if not rows:
                break
            for idx, item in enumerate(rows):
                if action == "txlist":
                    transfers.append(
                        _normalize_native_tx(
                            item,
                            prov,
                            native_symbol=native_symbol,
                            native_decimals=native_decimals,
                        )
                    )
                else:
                    transfers.append(_normalize_erc20_tx(item, prov, fallback_idx=idx))

            if len(rows) < page_size:
                break
            if len(transfers) >= limit:
                complete = False
                break
            page += 1

        return transfers, complete

    def fetch_first_seen_utc(self, address: str) -> datetime | None:
        """Query earliest-ever native or ERC-20 transfer timestamp (``sort=asc``, offset=1)."""
        normalized_addr = normalize_eth_address(address)
        api_key = self._cfg.require_etherscan_api_key()
        earliest_candidates: list[datetime] = []

        for action in ("txlist", "tokentx"):
            params: dict[str, str | int] = {
                "chainid": self._cfg.etherscan_chain_id,
                "module": "account",
                "action": action,
                "address": normalized_addr,
                "page": 1,
                "offset": 1,
                "sort": "asc",
                "apikey": api_key,
            }
            try:
                rows: list[dict[str, Any]] = self._http.get_json(
                    self._cfg.etherscan_base_url,
                    params=params,
                    validate_json=_validate_etherscan_envelope,
                )
            except IngestError:
                continue
            if rows and "timeStamp" in rows[0]:
                try:
                    earliest_candidates.append(
                        datetime.fromtimestamp(int(str(rows[0]["timeStamp"])), tz=UTC)
                    )
                except (ValueError, OverflowError):
                    continue

        return min(earliest_candidates) if earliest_candidates else None

    def fetch_case(
        self,
        address: str,
        *,
        limit: int = 50,
        case_id: str | None = None,
        filter_zero_value: bool = True,
        lookup_first_seen: bool = False,
        sort_order: Literal["desc", "asc"] = "desc",
    ) -> CaseBundle:
        """Fetch ETH and ERC-20 transfers for ``address`` (newest ``desc`` or earliest ``asc``)."""
        normalized_addr = normalize_eth_address(address)
        api_key = self._cfg.require_etherscan_api_key()
        chain_spec = resolve_evm_chain_spec(self._cfg.etherscan_chain_id)

        notes: list[str] = []
        if sort_order == "asc":
            notes.append("window_order=asc（首筆／案發初期交易視窗，由舊到新擷取）")
        complete = True
        collected: list[EvmTransfer] = []
        txlist_ok = False
        tokentx_failed = False

        try:
            native_txs, native_complete = self._fetch_action(
                action="txlist",
                address=normalized_addr,
                api_key=api_key,
                limit=limit,
                native_symbol=chain_spec.native_symbol,
                native_decimals=chain_spec.native_decimals,
                sort_order=sort_order,
            )
            txlist_ok = True
            collected.extend(native_txs)
            if not native_complete:
                complete = False
                notes.append("etherscan txlist reached page limit")
        except IngestError:
            raise

        try:
            erc20_txs, erc20_complete = self._fetch_action(
                action="tokentx",
                address=normalized_addr,
                api_key=api_key,
                limit=limit,
                sort_order=sort_order,
            )
            collected.extend(erc20_txs)
            if not erc20_complete:
                complete = False
                notes.append("etherscan tokentx reached page limit")
        except IngestError as exc:
            if not txlist_ok or not collected:
                raise
            tokentx_failed = True
            complete = False
            notes.append(f"partial data: etherscan tokentx failed ({type(exc).__name__})")

        # Deduplicate by (tx_hash, log_index) per references/data-sources.md §1.
        deduped: dict[tuple[str, int | None], EvmTransfer] = {}
        for tx in collected:
            key = (tx.tx_hash, tx.log_index)
            if key not in deduped:
                deduped[key] = tx

        merged = list(deduped.values())
        earliest_collected: datetime | None = (
            min(t.block_time for t in merged) if merged and sort_order == "asc" else None
        )

        if filter_zero_value:
            nonzero = [t for t in merged if t.amount > 0]
            filtered_count = len(merged) - len(nonzero)
            if filtered_count > 0:
                notes.append(f"filtered {filtered_count} zero-value transfer(s)")
            merged = nonzero

        if sort_order == "asc":
            # Keep the true earliest ``limit`` transfers across native + ERC-20 before re-ordering
            # newest-first within the captured window so later ERC-20 spam cannot evict genesis flows.
            merged.sort(
                key=lambda t: (
                    t.block_time,
                    t.tx_hash,
                    t.log_index if t.log_index is not None else -1,
                ),
                reverse=False,
            )
            if len(merged) > limit:
                merged = merged[:limit]
                complete = False
                notes.append(f"merged earliest transfers truncated to limit={limit}")
            merged.sort(
                key=lambda t: (
                    t.block_time,
                    t.tx_hash,
                    t.log_index if t.log_index is not None else -1,
                ),
                reverse=True,
            )
        else:
            merged.sort(
                key=lambda t: (
                    t.block_time,
                    t.tx_hash,
                    t.log_index if t.log_index is not None else -1,
                ),
                reverse=True,
            )
            if len(merged) > limit:
                merged = merged[:limit]
                complete = False
                notes.append(f"merged transfers truncated to limit={limit}")

        times = [t.block_time for t in merged]
        oldest_time = min(times) if times else None
        newest_time = max(times) if times else None
        if sort_order == "asc" and not tokentx_failed:
            first_seen_utc: datetime | None = earliest_collected or oldest_time
        else:
            first_seen_utc = oldest_time if complete else None
            if not complete and lookup_first_seen:
                looked_up = self.fetch_first_seen_utc(normalized_addr)
                if looked_up is not None:
                    first_seen_utc = (
                        min(looked_up, oldest_time) if oldest_time is not None else looked_up
                    )
                    notes.append(f"verified wallet first_seen_utc={first_seen_utc.isoformat()}")

        base_case_id = (
            f"eth-{normalized_addr[2:10]}"
            if chain_spec.chain_id == 1
            else f"evm{chain_spec.chain_id}-{normalized_addr[2:10]}"
        )
        default_case_id = base_case_id if sort_order == "desc" else f"{base_case_id}-asc"
        return CaseBundle(
            case_id=case_id or default_case_id,
            chain=Chain.ETHEREUM,
            target_address=normalized_addr,
            evm_chain_id=chain_spec.chain_id,
            evm_network=chain_spec.display_name,
            transactions=list(merged),
            coverage=Coverage(
                requested=limit,
                returned=len(merged),
                complete=complete,
                oldest=oldest_time,
                newest=newest_time,
                first_seen_utc=first_seen_utc,
                notes=notes,
            ),
        )
