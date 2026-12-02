"""Deterministic forensic analyzers: dust/poisoning detection, proportional taint shares,
CoinJoin-guarded BTC co-spend clustering, and offline sanctions watchlist screening.

Pure deterministic module inside ``tracecopilot.detect``:
- Never calls an LLM, never reads system clock, never makes network requests.
- Uses ``Decimal`` exclusively for monetary amounts and percentage shares (zero ``float``).
- Uses neutral, non-accusatory compliance language (see SKILL.md §4-A & ADR-0009).
"""

from __future__ import annotations

import re
import tomllib
import unicodedata
from collections import Counter, defaultdict
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from decimal import ROUND_HALF_UP, Decimal, InvalidOperation
from pathlib import Path
from typing import Literal

from tracecopilot.domain import BtcTransaction, CaseBundle, Chain, EvmTransfer

DEFAULT_FORENSICS_TOML = Path("config/forensics.toml")
DEFAULT_OFAC_TOML = Path("config/ofac_sdn.toml")
DEFAULT_BRIDGES_TOML = Path("config/evm_bridges.toml")
_SAFE_SYMBOL_RE = re.compile(r"[A-Za-z0-9 ._\-]{1,32}")
_INVALID_ASSET_PLACEHOLDER = "<invalid-token-name>"


def _sanitize_symbol(raw: str) -> str:
    normalized = unicodedata.normalize("NFKC", raw.strip())
    return normalized if _SAFE_SYMBOL_RE.fullmatch(normalized) else _INVALID_ASSET_PLACEHOLDER


PROPORTIONAL_EVM_METHOD = "按金額比例法（Proportional / Haircut，純 Decimal 計算）"
PROPORTIONAL_BTC_METHOD = (
    "按 UTXO 輸入輸出金額比例推導（Proportional Haircut，純 Decimal 計算，非單一對應邊）"
)
BTC_COSPEND_METHOD = "多輸入共同簽章啟發式（Common-Input-Ownership，已排除疑似 CoinJoin 交易）"

AlertKind = Literal[
    "zero_value_transfer",
    "address_poisoning_lookalike",
    "micro_dust_transfer",
]
FlowDirection = Literal["inbound", "outbound", "downstream_2hop"]
WatchlistSourceKind = Literal["official_ofac", "local_custom"]


@dataclass(frozen=True)
class ForensicsThresholds:
    """Thresholds loaded from ``config/forensics.toml`` (marked PROVISIONAL by default)."""

    dust_provisional: bool = True
    evm_dust_threshold: Decimal = Decimal("0.01")
    btc_dust_threshold_sat: int = 1000
    poison_prefix_len: int = 4
    poison_suffix_len: int = 4
    cluster_provisional: bool = True
    coinjoin_min_distinct_inputs: int = 3
    coinjoin_min_equal_outputs: int = 3
    gas_provisional: bool = True
    max_eth_seed_amount: Decimal = Decimal("0.8")
    max_other_native_seed_amount: Decimal = Decimal("50")
    min_token_outbound_amount: Decimal = Decimal("100")
    gas_max_delay_minutes: int = 120


@dataclass(frozen=True)
class DustPoisonAlert:
    """Neutral alert for zero-value transfers, address poisoning lookalikes, or micro-dust."""

    alert_type: AlertKind
    tx_hashes: tuple[str, ...]
    suspect_address: str
    mimicked_address: str | None
    asset_symbol: str
    amount_display: str
    provisional: bool
    summary_zh: str


@dataclass(frozen=True)
class FlowShareItem:
    """Proportional (haircut) fund-flow share item computed strictly with ``Decimal``."""

    direction: FlowDirection
    counterparty: str
    via_address: str | None
    asset_symbol: str
    amount: Decimal
    total_pool: Decimal
    share_pct: Decimal
    tx_count: int
    sample_tx_hashes: tuple[str, ...]
    method_label: str


@dataclass(frozen=True)
class BtcHeuristicCluster:
    """Deterministic Bitcoin multi-input co-spend cluster (CoinJoin-guarded)."""

    cluster_id: str
    addresses: tuple[str, ...]
    includes_target: bool
    tx_hashes: tuple[str, ...]
    provisional: bool
    derivation_method: str


@dataclass(frozen=True)
class SuspectedCoinJoinTx:
    """Multi-input equal-output BTC transaction excluded from co-spend clustering."""

    tx_hash: str
    distinct_input_count: int
    equal_output_count: int
    equal_output_sat: int
    note_zh: str


@dataclass(frozen=True)
class WatchlistEntry:
    """Single offline official or local analyst watchlist entry."""

    address: str
    chain: str
    source_kind: WatchlistSourceKind
    program: str
    designation: str
    source_url: str
    published_date: str


@dataclass(frozen=True)
class WatchlistHit:
    """Deterministic match against an offline sanctions or custom watchlist entry."""

    address: str
    role: str
    entry: WatchlistEntry
    tx_hashes: tuple[str, ...]
    review_note_zh: str


@dataclass(frozen=True)
class GasSeedingAlert:
    """Heuristic alert for small native gas funding shortly preceding ERC-20 outflow."""

    gas_provider: str
    funded_wallet: str
    gas_tx_hash: str
    gas_amount_display: str
    token_tx_hashes: tuple[str, ...]
    token_amount_display: str
    delay_seconds: int
    provisional: bool
    summary_zh: str


BridgeDirection = Literal["outbound_deposit", "inbound_release", "hop_interaction"]


@dataclass(frozen=True)
class BridgeContractEntry:
    """Documented official cross-chain bridge contract from ``config/evm_bridges.toml``."""

    chain_id: int
    address: str
    protocol_name: str
    contract_role: str
    peer_network: str
    peer_chain_id: int
    source_url: str
    verified_on: str


@dataclass(frozen=True)
class BridgeInteractionAlert:
    """Deterministic match when case transactions interact with a documented bridge contract."""

    bridge_address: str
    protocol_name: str
    contract_role: str
    direction: BridgeDirection
    peer_network: str
    peer_chain_id: int
    asset_symbol: str
    total_amount: Decimal
    amount_display: str
    tx_count: int
    tx_hashes: tuple[str, ...]
    source_url: str
    summary_zh: str


@dataclass(frozen=True)
class ForensicsAnalysis:
    """Aggregated deterministic forensic signals for a ``CaseBundle``."""

    dust_poison_alerts: tuple[DustPoisonAlert, ...]
    noisy_tx_keys: frozenset[str]
    noisy_tx_hashes: frozenset[str]
    inbound_shares: tuple[FlowShareItem, ...]
    outbound_shares: tuple[FlowShareItem, ...]
    downstream_2hop_shares: tuple[FlowShareItem, ...]
    btc_clusters: tuple[BtcHeuristicCluster, ...]
    suspected_coinjoins: tuple[SuspectedCoinJoinTx, ...]
    watchlist_hits: tuple[WatchlistHit, ...]
    checked_watchlist_count: int
    gas_seeding_alerts: tuple[GasSeedingAlert, ...] = ()
    bridge_alerts: tuple[BridgeInteractionAlert, ...] = ()
    checked_bridge_count: int = 0


def make_tx_filter_key(tx: EvmTransfer | BtcTransaction) -> str:
    """Build a unique per-record key for transaction-level filtering."""
    if isinstance(tx, EvmTransfer):
        suffix = str(tx.log_index) if tx.log_index is not None else "native"
        return f"evm:{tx.tx_hash.lower()}:{suffix}"
    return f"btc:{tx.tx_hash.lower()}"


def normalize_watchlist_key(address: str) -> str:
    """Normalize EVM or Bech32 addresses to lowercase; preserve Base58 case."""
    stripped = address.strip()
    lowered = stripped.lower()
    if lowered.startswith(("0x", "bc1", "tb1")):
        return lowered
    return stripped


def _pct(part: Decimal, whole: Decimal) -> Decimal:
    if whole <= Decimal(0) or part <= Decimal(0):
        return Decimal("0.00")
    return ((part * Decimal(100)) / whole).quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)


def _quantize_2(val: Decimal) -> Decimal:
    return val.quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)


def load_forensics_thresholds(path: Path = DEFAULT_FORENSICS_TOML) -> ForensicsThresholds:
    """Load ``config/forensics.toml`` or fall back to safe provisional defaults."""
    if not path.is_file():
        return ForensicsThresholds()
    try:
        with path.open("rb") as fh:
            raw = tomllib.load(fh)
    except (OSError, tomllib.TOMLDecodeError):
        return ForensicsThresholds()

    dp = raw.get("dusting_and_poisoning")
    dp_map = dp if isinstance(dp, dict) else {}
    bc = raw.get("btc_clustering")
    bc_map = bc if isinstance(bc, dict) else {}
    gs = raw.get("gas_seeding")
    gs_map = gs if isinstance(gs, dict) else {}

    def _dec_or(raw_val: object, fallback: str) -> Decimal:
        if isinstance(raw_val, (str, int)):
            try:
                parsed = Decimal(str(raw_val))
                if parsed >= Decimal(0):
                    return parsed
            except InvalidOperation:
                pass
        return Decimal(fallback)

    evm_dust = _dec_or(dp_map.get("evm_dust_threshold"), "0.01")
    btc_dust = int(dp_map.get("btc_dust_threshold_sat", 1000))
    prefix_len = max(2, int(dp_map.get("poison_prefix_len", 4)))
    suffix_len = max(2, int(dp_map.get("poison_suffix_len", 4)))
    cj_in = max(2, int(bc_map.get("coinjoin_min_distinct_inputs", 3)))
    cj_out = max(2, int(bc_map.get("coinjoin_min_equal_outputs", 3)))

    return ForensicsThresholds(
        dust_provisional=bool(dp_map.get("provisional", True)),
        evm_dust_threshold=evm_dust,
        btc_dust_threshold_sat=max(0, btc_dust),
        poison_prefix_len=prefix_len,
        poison_suffix_len=suffix_len,
        cluster_provisional=bool(bc_map.get("provisional", True)),
        coinjoin_min_distinct_inputs=cj_in,
        coinjoin_min_equal_outputs=cj_out,
        gas_provisional=bool(gs_map.get("provisional", True)),
        max_eth_seed_amount=_dec_or(gs_map.get("max_eth_seed_amount"), "0.8"),
        max_other_native_seed_amount=_dec_or(gs_map.get("max_other_native_seed_amount"), "50"),
        min_token_outbound_amount=_dec_or(gs_map.get("min_token_outbound_amount"), "100"),
        gas_max_delay_minutes=max(1, int(gs_map.get("max_delay_minutes", 120))),
    )


def load_ofac_watchlist(path: Path = DEFAULT_OFAC_TOML) -> list[WatchlistEntry]:
    """Load documented offline OFAC SDN entries from ``config/ofac_sdn.toml``."""
    if not path.is_file():
        return []
    try:
        with path.open("rb") as fh:
            raw = tomllib.load(fh)
    except (OSError, tomllib.TOMLDecodeError):
        return []

    default_url = str(raw.get("source_url", "https://ofac.treasury.gov/sanctions-list-service"))
    entries_raw = raw.get("entries")
    if not isinstance(entries_raw, list):
        return []

    parsed: list[WatchlistEntry] = []
    for item in entries_raw:
        if not isinstance(item, dict):
            continue
        addr = str(item.get("address", "")).strip()
        chain = str(item.get("chain", "")).strip().lower()
        if not addr or chain not in {"ethereum", "bitcoin"}:
            continue
        parsed.append(
            WatchlistEntry(
                address=addr.lower() if chain == "ethereum" else addr,
                chain=chain,
                source_kind="official_ofac",
                program=str(item.get("program", "OFAC-SDN")).strip(),
                designation=str(item.get("designation", "OFAC SDN Public Designation")).strip(),
                source_url=str(item.get("source_url", default_url)).strip(),
                published_date=str(item.get("published_date", "")).strip(),
            )
        )
    return parsed


def _extract_lookalike_affixes(
    address: str,
    chain: Chain,
    *,
    prefix_len: int,
    suffix_len: int,
) -> tuple[str, str] | None:
    stripped = address.strip()
    if chain == Chain.ETHEREUM:
        low = stripped.lower()
        if not low.startswith("0x") or len(low) != 42:
            return None
        body = low[2:]
        return body[:prefix_len], body[-suffix_len:]

    low = stripped.lower()
    if low.startswith(("bc1q", "bc1p", "tb1q", "tb1p")) and len(low) >= 4 + prefix_len + suffix_len:
        body = low[4:]
        return body[:prefix_len], body[-suffix_len:]
    if stripped.startswith(("1", "3")) and len(stripped) >= 1 + prefix_len + suffix_len:
        body = stripped[1:]
        return body[:prefix_len], body[-suffix_len:]
    return None


def detect_poisoning_and_dust(
    bundle: CaseBundle,
    thresholds: ForensicsThresholds,
) -> tuple[tuple[DustPoisonAlert, ...], frozenset[str], frozenset[str]]:
    """Detect zero-value transfers, lookalike address poisoning, and micro-dust transfers."""
    alerts: list[DustPoisonAlert] = []
    noisy_keys: set[str] = set()
    noisy_hashes: set[str] = set()

    target_norm = normalize_watchlist_key(bundle.target_address)
    addr_volume: dict[str, Decimal] = defaultdict(lambda: Decimal(0))
    addr_display: dict[str, str] = {target_norm: bundle.target_address}
    addr_tx_hashes: dict[str, list[str]] = defaultdict(list)
    addr_tx_keys: dict[str, list[str]] = defaultdict(list)

    for tx in bundle.transactions:
        key = make_tx_filter_key(tx)
        if isinstance(tx, EvmTransfer):
            peers = [tx.from_addr] + ([tx.to_addr] if tx.to_addr is not None else [])
            for p in peers:
                p_norm = normalize_watchlist_key(p)
                addr_display.setdefault(p_norm, p)
                addr_volume[p_norm] += tx.amount
                if tx.tx_hash not in addr_tx_hashes[p_norm]:
                    addr_tx_hashes[p_norm].append(tx.tx_hash)
                addr_tx_keys[p_norm].append(key)

            counterparty = (
                (tx.to_addr or "<contract-creation>")
                if normalize_watchlist_key(tx.from_addr) == target_norm
                else tx.from_addr
            )
            safe_sym = _sanitize_symbol(tx.asset_symbol)
            if tx.amount == Decimal(0):
                noisy_keys.add(key)
                noisy_hashes.add(tx.tx_hash.lower())
                alerts.append(
                    DustPoisonAlert(
                        alert_type="zero_value_transfer",
                        tx_hashes=(tx.tx_hash,),
                        suspect_address=counterparty,
                        mimicked_address=None,
                        asset_symbol=safe_sym,
                        amount_display=f"0 {safe_sym}",
                        provisional=thresholds.dust_provisional,
                        summary_zh=(
                            f"偵測到金額為 0 之移轉事件（{safe_sym}），"
                            "常見於零元授權或地址投毒干擾雜訊，建議複核時留意。"
                        ),
                    )
                )
            elif Decimal(0) < tx.amount <= thresholds.evm_dust_threshold:
                noisy_keys.add(key)
                noisy_hashes.add(tx.tx_hash.lower())
                alerts.append(
                    DustPoisonAlert(
                        alert_type="micro_dust_transfer",
                        tx_hashes=(tx.tx_hash,),
                        suspect_address=counterparty,
                        mimicked_address=None,
                        asset_symbol=safe_sym,
                        amount_display=f"{tx.amount} {safe_sym}",
                        provisional=thresholds.dust_provisional,
                        summary_zh=(
                            f"偵測到極小額粉塵移轉（<= {thresholds.evm_dust_threshold} {safe_sym}），"
                            "可能為粉塵測試或廣告投毒雜訊（暫定閾值）。"
                        ),
                    )
                )
        else:
            for leg in [*tx.inputs, *tx.outputs]:
                if leg.address is None:
                    continue
                p_norm = normalize_watchlist_key(leg.address)
                addr_display.setdefault(p_norm, leg.address)
                addr_volume[p_norm] += Decimal(leg.value_sat)
                if tx.tx_hash not in addr_tx_hashes[p_norm]:
                    addr_tx_hashes[p_norm].append(tx.tx_hash)
                addr_tx_keys[p_norm].append(key)

            dust_legs = [
                leg
                for leg in tx.outputs
                if leg.address is not None
                and 0 < leg.value_sat <= thresholds.btc_dust_threshold_sat
            ]
            if dust_legs and len(tx.outputs) > 0:
                first_leg = dust_legs[0]
                all_outputs_dust = all(
                    leg.value_sat <= thresholds.btc_dust_threshold_sat for leg in tx.outputs
                )
                if all_outputs_dust:
                    noisy_keys.add(key)
                    noisy_hashes.add(tx.tx_hash.lower())
                alerts.append(
                    DustPoisonAlert(
                        alert_type="micro_dust_transfer",
                        tx_hashes=(tx.tx_hash,),
                        suspect_address=first_leg.address or "<non-standard-script>",
                        mimicked_address=None,
                        asset_symbol="BTC (sat)",
                        amount_display=f"{first_leg.value_sat} sat",
                        provisional=thresholds.dust_provisional,
                        summary_zh=(
                            f"偵測到極小額 UTXO 粉塵輸出（<= {thresholds.btc_dust_threshold_sat} sat），"
                            "可能為鏈上粉塵標記雜訊（暫定閾值）。"
                        ),
                    )
                )

    # Check lookalike address poisoning across all distinct addresses in the bundle.
    affix_buckets: dict[tuple[str, str], list[str]] = defaultdict(list)
    for norm_addr, disp_addr in addr_display.items():
        affixes = _extract_lookalike_affixes(
            disp_addr,
            bundle.chain,
            prefix_len=thresholds.poison_prefix_len,
            suffix_len=thresholds.poison_suffix_len,
        )
        if affixes is not None:
            affix_buckets[affixes].append(norm_addr)

    for (pref, suff), group in sorted(affix_buckets.items()):
        if len(group) < 2:
            continue
        # Reference address = target_address if in group, otherwise highest-volume address.
        ranked = sorted(
            group,
            key=lambda a: (0 if a == target_norm else 1, -addr_volume[a], a),
        )
        primary = ranked[0]
        for suspect in ranked[1:]:
            for k in addr_tx_keys[suspect]:
                noisy_keys.add(k)
            for h in addr_tx_hashes[suspect]:
                noisy_hashes.add(h.lower())
            alerts.append(
                DustPoisonAlert(
                    alert_type="address_poisoning_lookalike",
                    tx_hashes=tuple(addr_tx_hashes[suspect][:8]),
                    suspect_address=addr_display[suspect],
                    mimicked_address=addr_display[primary],
                    asset_symbol="-",
                    amount_display=str(addr_volume[suspect]),
                    provisional=thresholds.dust_provisional,
                    summary_zh=(
                        f"疑似首尾同碼地址投毒雜訊：地址與 {addr_display[primary]} "
                        f"共享前綴 '{pref}' 與後綴 '{suff}'，請專責人員務必核對完整 42／Bech32 字元。"
                    ),
                )
            )

    return tuple(alerts), frozenset(noisy_keys), frozenset(noisy_hashes)


def analyze_flow_exposure_and_clusters(
    bundle: CaseBundle,
    thresholds: ForensicsThresholds,
) -> tuple[
    tuple[FlowShareItem, ...],
    tuple[FlowShareItem, ...],
    tuple[FlowShareItem, ...],
    tuple[BtcHeuristicCluster, ...],
    tuple[SuspectedCoinJoinTx, ...],
]:
    """Compute proportional (haircut) flow shares and CoinJoin-guarded BTC clusters."""
    target_norm = normalize_watchlist_key(bundle.target_address)

    if bundle.chain == Chain.ETHEREUM:
        in_by_asset_peer: dict[tuple[str, str], Decimal] = defaultdict(lambda: Decimal(0))
        in_hashes: dict[tuple[str, str], list[str]] = defaultdict(list)
        in_counts: Counter[tuple[str, str]] = Counter()
        in_totals: dict[str, Decimal] = defaultdict(lambda: Decimal(0))

        out_by_asset_peer: dict[tuple[str, str], Decimal] = defaultdict(lambda: Decimal(0))
        out_hashes: dict[tuple[str, str], list[str]] = defaultdict(list)
        out_counts: Counter[tuple[str, str]] = Counter()
        out_totals: dict[str, Decimal] = defaultdict(lambda: Decimal(0))

        hop2_by_asset: dict[tuple[str, str, str], Decimal] = defaultdict(lambda: Decimal(0))
        hop2_hashes: dict[tuple[str, str, str], list[str]] = defaultdict(list)
        hop2_counts: Counter[tuple[str, str, str]] = Counter()
        hop1_total_out: dict[tuple[str, str], Decimal] = defaultdict(lambda: Decimal(0))

        for tx in bundle.transactions:
            if not isinstance(tx, EvmTransfer) or tx.amount <= Decimal(0):
                continue
            sym = _sanitize_symbol(tx.asset_symbol)
            f_norm = normalize_watchlist_key(tx.from_addr)
            t_norm = normalize_watchlist_key(tx.to_addr) if tx.to_addr is not None else ""

            if t_norm == target_norm and f_norm != target_norm:
                pair = (sym, tx.from_addr)
                in_by_asset_peer[pair] += tx.amount
                in_totals[sym] += tx.amount
                in_counts[pair] += 1
                if tx.tx_hash not in in_hashes[pair]:
                    in_hashes[pair].append(tx.tx_hash)
            elif f_norm == target_norm and tx.to_addr is not None and t_norm != target_norm:
                pair = (sym, tx.to_addr)
                out_by_asset_peer[pair] += tx.amount
                out_totals[sym] += tx.amount
                out_counts[pair] += 1
                if tx.tx_hash not in out_hashes[pair]:
                    out_hashes[pair].append(tx.tx_hash)
            elif f_norm != target_norm and tx.to_addr is not None and t_norm != target_norm:
                triple = (sym, tx.from_addr, tx.to_addr)
                hop2_by_asset[triple] += tx.amount
                hop1_total_out[(sym, f_norm)] += tx.amount
                hop2_counts[triple] += 1
                if tx.tx_hash not in hop2_hashes[triple]:
                    hop2_hashes[triple].append(tx.tx_hash)

        inbound_items = sorted(
            [
                FlowShareItem(
                    direction="inbound",
                    counterparty=peer,
                    via_address=None,
                    asset_symbol=sym,
                    amount=amt,
                    total_pool=in_totals[sym],
                    share_pct=_pct(amt, in_totals[sym]),
                    tx_count=in_counts[(sym, peer)],
                    sample_tx_hashes=tuple(in_hashes[(sym, peer)][:5]),
                    method_label=PROPORTIONAL_EVM_METHOD,
                )
                for (sym, peer), amt in in_by_asset_peer.items()
            ],
            key=lambda x: (x.asset_symbol, -x.share_pct, -x.amount, x.counterparty),
        )

        outbound_items = sorted(
            [
                FlowShareItem(
                    direction="outbound",
                    counterparty=peer,
                    via_address=None,
                    asset_symbol=sym,
                    amount=amt,
                    total_pool=out_totals[sym],
                    share_pct=_pct(amt, out_totals[sym]),
                    tx_count=out_counts[(sym, peer)],
                    sample_tx_hashes=tuple(out_hashes[(sym, peer)][:5]),
                    method_label=PROPORTIONAL_EVM_METHOD,
                )
                for (sym, peer), amt in out_by_asset_peer.items()
            ],
            key=lambda x: (x.asset_symbol, -x.share_pct, -x.amount, x.counterparty),
        )

        out_by_norm: dict[tuple[str, str], Decimal] = {
            (sym, normalize_watchlist_key(peer)): amt
            for (sym, peer), amt in out_by_asset_peer.items()
        }
        hop2_items: list[FlowShareItem] = []
        for (sym, hop1, hop2), hop2_amt in hop2_by_asset.items():
            hop1_norm = normalize_watchlist_key(hop1)
            from_target = out_by_norm.get((sym, hop1_norm), Decimal(0))
            total_target_out = out_totals.get(sym, Decimal(0))
            hop1_out_pool = hop1_total_out.get((sym, hop1_norm), Decimal(0))
            if (
                from_target <= Decimal(0)
                or total_target_out <= Decimal(0)
                or hop1_out_pool <= Decimal(0)
            ):
                continue
            w1 = from_target / total_target_out
            w2 = hop2_amt / hop1_out_pool
            effective_pct = (w1 * w2 * Decimal(100)).quantize(
                Decimal("0.01"), rounding=ROUND_HALF_UP
            )
            attributed_amt = _quantize_2(from_target * w2)
            hop2_items.append(
                FlowShareItem(
                    direction="downstream_2hop",
                    counterparty=hop2,
                    via_address=hop1,
                    asset_symbol=sym,
                    amount=attributed_amt,
                    total_pool=total_target_out,
                    share_pct=effective_pct,
                    tx_count=hop2_counts[(sym, hop1, hop2)],
                    sample_tx_hashes=tuple(hop2_hashes[(sym, hop1, hop2)][:5]),
                    method_label=PROPORTIONAL_EVM_METHOD,
                )
            )
        hop2_items.sort(key=lambda x: (x.asset_symbol, -x.share_pct, -x.amount, x.counterparty))
        return tuple(inbound_items), tuple(outbound_items), tuple(hop2_items), (), ()

    # Bitcoin UTXO proportional haircut + CoinJoin-guarded co-spend clustering.
    btc_in_peer: dict[str, Decimal] = defaultdict(lambda: Decimal(0))
    btc_in_hashes: dict[str, list[str]] = defaultdict(list)
    btc_in_counts: Counter[str] = Counter()

    btc_out_peer: dict[str, Decimal] = defaultdict(lambda: Decimal(0))
    btc_out_hashes: dict[str, list[str]] = defaultdict(list)
    btc_out_counts: Counter[str] = Counter()

    parent: dict[str, str] = {}
    cluster_tx_map: dict[str, list[str]] = defaultdict(list)
    coinjoins: list[SuspectedCoinJoinTx] = []

    def _find(x: str) -> str:
        parent.setdefault(x, x)
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    def _union(a: str, b: str) -> None:
        ra, rb = _find(a), _find(b)
        if ra != rb:
            if ra < rb:
                parent[rb] = ra
            else:
                parent[ra] = rb

    for tx in bundle.transactions:
        if not isinstance(tx, BtcTransaction):
            continue
        total_in = sum((Decimal(leg.value_sat) for leg in tx.inputs), Decimal(0))
        total_out = sum((Decimal(leg.value_sat) for leg in tx.outputs), Decimal(0))
        target_in = sum(
            (
                Decimal(leg.value_sat)
                for leg in tx.inputs
                if leg.address is not None and normalize_watchlist_key(leg.address) == target_norm
            ),
            Decimal(0),
        )
        target_out = sum(
            (
                Decimal(leg.value_sat)
                for leg in tx.outputs
                if leg.address is not None and normalize_watchlist_key(leg.address) == target_norm
            ),
            Decimal(0),
        )

        if target_out > Decimal(0) and total_in > Decimal(0):
            in_by_addr: dict[str, Decimal] = defaultdict(lambda: Decimal(0))
            for leg in tx.inputs:
                if leg.address is not None and normalize_watchlist_key(leg.address) != target_norm:
                    in_by_addr[leg.address] += Decimal(leg.value_sat)
            for peer_addr, peer_in in in_by_addr.items():
                attrib = _quantize_2((target_out * peer_in) / total_in)
                if attrib > Decimal(0):
                    btc_in_peer[peer_addr] += attrib
                    btc_in_counts[peer_addr] += 1
                    if tx.tx_hash not in btc_in_hashes[peer_addr]:
                        btc_in_hashes[peer_addr].append(tx.tx_hash)

        if target_in > Decimal(0) and total_in > Decimal(0) and total_out > Decimal(0):
            w_target = target_in / total_in
            out_by_addr: dict[str, Decimal] = defaultdict(lambda: Decimal(0))
            for leg in tx.outputs:
                if leg.address is not None and normalize_watchlist_key(leg.address) != target_norm:
                    out_by_addr[leg.address] += Decimal(leg.value_sat)
            for peer_addr, peer_out in out_by_addr.items():
                attrib = _quantize_2(peer_out * w_target)
                if attrib > Decimal(0):
                    btc_out_peer[peer_addr] += attrib
                    btc_out_counts[peer_addr] += 1
                    if tx.tx_hash not in btc_out_hashes[peer_addr]:
                        btc_out_hashes[peer_addr].append(tx.tx_hash)

        # Multi-input co-spend heuristic with CoinJoin guard
        distinct_inputs = sorted({leg.address for leg in tx.inputs if leg.address is not None})
        if len(distinct_inputs) >= 2:
            nonzero_out_vals = [leg.value_sat for leg in tx.outputs if leg.value_sat > 0]
            val_counts = Counter(nonzero_out_vals)
            best_val, max_eq = val_counts.most_common(1)[0] if val_counts else (0, 0)
            if (
                len(distinct_inputs) >= thresholds.coinjoin_min_distinct_inputs
                and max_eq >= thresholds.coinjoin_min_equal_outputs
            ):
                coinjoins.append(
                    SuspectedCoinJoinTx(
                        tx_hash=tx.tx_hash,
                        distinct_input_count=len(distinct_inputs),
                        equal_output_count=max_eq,
                        equal_output_sat=best_val,
                        note_zh=(
                            f"疑似 CoinJoin 多方等額輸出交易（{len(distinct_inputs)} 個不同輸入地址、"
                            f"{max_eq} 筆等額 {best_val} sat 輸出），已排除同源聚類以避免誤判。"
                        ),
                    )
                )
            else:
                first_addr = distinct_inputs[0]
                for other_addr in distinct_inputs[1:]:
                    _union(first_addr, other_addr)
                for a in distinct_inputs:
                    if tx.tx_hash not in cluster_tx_map[a]:
                        cluster_tx_map[a].append(tx.tx_hash)

    btc_in_pool = sum(btc_in_peer.values(), Decimal(0))
    btc_out_pool = sum(btc_out_peer.values(), Decimal(0))

    btc_inbound = sorted(
        [
            FlowShareItem(
                direction="inbound",
                counterparty=peer,
                via_address=None,
                asset_symbol="BTC (sat)",
                amount=amt,
                total_pool=btc_in_pool,
                share_pct=_pct(amt, btc_in_pool),
                tx_count=btc_in_counts[peer],
                sample_tx_hashes=tuple(btc_in_hashes[peer][:5]),
                method_label=PROPORTIONAL_BTC_METHOD,
            )
            for peer, amt in btc_in_peer.items()
        ],
        key=lambda x: (-x.share_pct, -x.amount, x.counterparty),
    )

    btc_outbound = sorted(
        [
            FlowShareItem(
                direction="outbound",
                counterparty=peer,
                via_address=None,
                asset_symbol="BTC (sat)",
                amount=amt,
                total_pool=btc_out_pool,
                share_pct=_pct(amt, btc_out_pool),
                tx_count=btc_out_counts[peer],
                sample_tx_hashes=tuple(btc_out_hashes[peer][:5]),
                method_label=PROPORTIONAL_BTC_METHOD,
            )
            for peer, amt in btc_out_peer.items()
        ],
        key=lambda x: (-x.share_pct, -x.amount, x.counterparty),
    )

    grouped_members: dict[str, list[str]] = defaultdict(list)
    for addr in sorted(parent.keys()):
        grouped_members[_find(addr)].append(addr)

    clusters: list[BtcHeuristicCluster] = []
    cluster_idx = 1
    for _root, members in sorted(grouped_members.items(), key=lambda kv: (-len(kv[1]), kv[0])):
        if len(members) < 2:
            continue
        txs_union: list[str] = []
        for m in members:
            for h in cluster_tx_map[m]:
                if h not in txs_union:
                    txs_union.append(h)
        has_target = any(normalize_watchlist_key(m) == target_norm for m in members)
        clusters.append(
            BtcHeuristicCluster(
                cluster_id=f"CLUSTER-{cluster_idx:02d}",
                addresses=tuple(members),
                includes_target=has_target,
                tx_hashes=tuple(txs_union[:10]),
                provisional=thresholds.cluster_provisional,
                derivation_method=BTC_COSPEND_METHOD,
            )
        )
        cluster_idx += 1

    return (
        tuple(btc_inbound),
        tuple(btc_outbound),
        (),
        tuple(clusters),
        tuple(coinjoins),
    )


def match_sanctions_watchlist(
    bundle: CaseBundle,
    entries: Sequence[WatchlistEntry],
) -> tuple[WatchlistHit, ...]:
    """Deterministically screen bundle addresses against offline watchlist entries."""
    chain_str = bundle.chain.value
    by_norm: dict[str, WatchlistEntry] = {}
    for entry in entries:
        if entry.chain != chain_str:
            continue
        norm = normalize_watchlist_key(entry.address)
        # Prefer official_ofac entry if both official and custom contain the same address.
        if norm not in by_norm or entry.source_kind == "official_ofac":
            by_norm[norm] = entry

    target_norm = normalize_watchlist_key(bundle.target_address)
    observed_txs: dict[str, list[str]] = defaultdict(list)
    display_map: dict[str, str] = {target_norm: bundle.target_address}
    observed_txs[target_norm] = []

    for tx in bundle.transactions:
        if isinstance(tx, EvmTransfer):
            candidates: Iterable[str | None] = (tx.from_addr, tx.to_addr)
        else:
            candidates = [leg.address for leg in [*tx.inputs, *tx.outputs]]
        for raw_addr in candidates:
            if not raw_addr:
                continue
            norm = normalize_watchlist_key(raw_addr)
            display_map.setdefault(norm, raw_addr)
            if tx.tx_hash not in observed_txs[norm]:
                observed_txs[norm].append(tx.tx_hash)

    hits: list[WatchlistHit] = []
    for norm_addr, tx_list in sorted(observed_txs.items()):
        matched_entry = by_norm.get(norm_addr)
        if matched_entry is None:
            continue
        role = "目標查詢地址" if norm_addr == target_norm else "交易對手地址"
        source_label = (
            f"美國財政部 OFAC SDN 公開清單（{matched_entry.program}，公告日 {matched_entry.published_date or '未註明'}）"
            if matched_entry.source_kind == "official_ofac"
            else f"本機自訂觀察清單（{matched_entry.program}）"
        )
        hits.append(
            WatchlistHit(
                address=display_map[norm_addr],
                role=role,
                entry=matched_entry,
                tx_hashes=tuple(tx_list[:10]),
                review_note_zh=(
                    f"此{role}命中離線清單：{source_label} — {matched_entry.designation}。"
                    "本提示僅供專責人員執行強化盡職調查（EDD）與人工複核，系統不自動認定。"
                ),
            )
        )
    return tuple(hits)


def detect_gas_fee_seeding(
    bundle: CaseBundle,
    thresholds: ForensicsThresholds,
) -> tuple[GasSeedingAlert, ...]:
    """Detect small native gas transfers shortly followed by substantial ERC-20 token outflows."""
    if bundle.chain != Chain.ETHEREUM:
        return ()

    evm_txs = [
        tx for tx in bundle.transactions if isinstance(tx, EvmTransfer) and tx.amount > Decimal(0)
    ]
    if not evm_txs:
        return ()

    native_in_by_wallet: dict[str, list[EvmTransfer]] = defaultdict(list)
    token_out_by_wallet: dict[str, list[EvmTransfer]] = defaultdict(list)
    display_by_norm: dict[str, str] = {}

    for tx in evm_txs:
        if tx.to_addr is None:
            continue
        f_norm = normalize_watchlist_key(tx.from_addr)
        t_norm = normalize_watchlist_key(tx.to_addr)
        display_by_norm.setdefault(f_norm, tx.from_addr)
        display_by_norm.setdefault(t_norm, tx.to_addr)
        if f_norm == t_norm:
            continue

        if tx.asset_contract is None:
            sym_upper = _sanitize_symbol(tx.asset_symbol).upper()
            max_seed = (
                thresholds.max_eth_seed_amount
                if sym_upper == "ETH"
                else thresholds.max_other_native_seed_amount
            )
            if tx.amount <= max_seed:
                native_in_by_wallet[t_norm].append(tx)
        elif tx.amount >= thresholds.min_token_outbound_amount:
            token_out_by_wallet[f_norm].append(tx)

    max_window_s = thresholds.gas_max_delay_minutes * 60
    alerts: list[GasSeedingAlert] = []

    for wallet_norm in sorted(set(native_in_by_wallet) & set(token_out_by_wallet)):
        seeds = sorted(native_in_by_wallet[wallet_norm], key=lambda t: (t.block_time, t.tx_hash))
        outflows = sorted(token_out_by_wallet[wallet_norm], key=lambda t: (t.block_time, t.tx_hash))

        for seed_tx in seeds:
            matched_out = [
                out_tx
                for out_tx in outflows
                if 0
                <= int((out_tx.block_time - seed_tx.block_time).total_seconds())
                <= max_window_s
                and normalize_watchlist_key(out_tx.to_addr or "")
                != normalize_watchlist_key(seed_tx.from_addr)
            ]
            if not matched_out:
                continue

            first_delay = int((matched_out[0].block_time - seed_tx.block_time).total_seconds())
            delay_min = max(1, (first_delay + 59) // 60) if first_delay > 0 else 0
            totals_by_sym: dict[str, Decimal] = defaultdict(lambda: Decimal(0))
            for out_tx in matched_out:
                totals_by_sym[_sanitize_symbol(out_tx.asset_symbol)] += out_tx.amount
            token_disp = " + ".join(f"{amt} {sym}" for sym, amt in sorted(totals_by_sym.items()))
            gas_sym = _sanitize_symbol(seed_tx.asset_symbol)
            gas_disp = f"{seed_tx.amount} {gas_sym}"
            token_hashes = tuple(dict.fromkeys(t.tx_hash for t in matched_out))

            alerts.append(
                GasSeedingAlert(
                    gas_provider=seed_tx.from_addr,
                    funded_wallet=display_by_norm[wallet_norm],
                    gas_tx_hash=seed_tx.tx_hash,
                    gas_amount_display=gas_disp,
                    token_tx_hashes=token_hashes,
                    token_amount_display=token_disp,
                    delay_seconds=first_delay,
                    provisional=thresholds.gas_provisional,
                    summary_zh=(
                        f"地址收受外部小額原生礦工費（{gas_disp}）後約 {delay_min} 分鐘內即轉出代幣（{token_disp}），"
                        "呈現疑似「手續費母錢包打氣（Gas-Fee Seeding）」特徵（實務上免洗錢包無主鏈幣付 Gas，"
                        "常由固定母錢包派發小額 ETH／POL 或於 Tron 鏈派發 TRX 手續費後立即移轉穩定幣；啟發式提示，供專責人員複核共源關聯）。"
                    ),
                )
            )
            break

    return tuple(alerts)


def load_evm_bridges(path: Path = DEFAULT_BRIDGES_TOML) -> list[BridgeContractEntry]:
    """Load documented official cross-chain bridge contracts from ``config/evm_bridges.toml``."""
    if not path.is_file():
        return []
    try:
        with path.open("rb") as fh:
            raw = tomllib.load(fh)
    except (OSError, tomllib.TOMLDecodeError):
        return []

    raw_items = raw.get("bridges")
    if not isinstance(raw_items, list):
        return []

    entries: list[BridgeContractEntry] = []
    for item in raw_items:
        if not isinstance(item, dict):
            continue
        addr = normalize_watchlist_key(str(item.get("address") or ""))
        protocol = str(item.get("protocol_name") or "").strip()
        if not addr or not protocol:
            continue
        try:
            chain_id = int(str(item.get("chain_id", 1)))
            peer_chain_id = int(str(item.get("peer_chain_id", 0)))
        except ValueError:
            continue
        entries.append(
            BridgeContractEntry(
                chain_id=chain_id,
                address=addr,
                protocol_name=protocol,
                contract_role=str(item.get("contract_role") or "Bridge Contract").strip(),
                peer_network=str(item.get("peer_network") or "跨鏈網路").strip(),
                peer_chain_id=peer_chain_id,
                source_url=str(item.get("source_url") or "").strip(),
                verified_on=str(item.get("verified_on") or "").strip(),
            )
        )
    return entries


def detect_bridge_interactions(
    bundle: CaseBundle,
    bridge_entries: Sequence[BridgeContractEntry] | None = None,
) -> tuple[BridgeInteractionAlert, ...]:
    """Match EVM transfers against documented official cross-chain bridge contracts."""
    if bundle.chain != Chain.ETHEREUM:
        return ()

    entries = list(bridge_entries) if bridge_entries is not None else load_evm_bridges()
    active_chain_id = bundle.evm_chain_id or 1
    by_addr: dict[str, BridgeContractEntry] = {
        normalize_watchlist_key(e.address): e for e in entries if e.chain_id == active_chain_id
    }
    if not by_addr:
        return ()

    target_norm = normalize_watchlist_key(bundle.target_address)
    grouped: dict[tuple[str, BridgeDirection, str], list[EvmTransfer]] = defaultdict(list)

    for tx in bundle.transactions:
        if not isinstance(tx, EvmTransfer) or tx.amount <= Decimal(0):
            continue
        from_norm = normalize_watchlist_key(tx.from_addr)
        to_norm = normalize_watchlist_key(tx.to_addr or "")
        safe_sym = _sanitize_symbol(tx.asset_symbol)

        if to_norm in by_addr:
            direction: BridgeDirection = (
                "outbound_deposit" if from_norm == target_norm else "hop_interaction"
            )
            grouped[(to_norm, direction, safe_sym)].append(tx)
        elif from_norm in by_addr:
            direction = "inbound_release" if to_norm == target_norm else "hop_interaction"
            grouped[(from_norm, direction, safe_sym)].append(tx)

    alerts: list[BridgeInteractionAlert] = []
    for (bridge_norm, direction, safe_sym), txs in sorted(grouped.items()):
        entry = by_addr[bridge_norm]
        total_amt = sum((t.amount for t in txs), Decimal(0))
        tx_hashes = tuple(dict.fromkeys(t.tx_hash for t in txs))
        amt_disp = f"{total_amt} {safe_sym}"
        if direction == "outbound_deposit":
            dir_zh = "轉出至跨鏈橋合約（疑似跨鏈出金）"
            action_hint = f"建議切換至 {entry.peer_network} 或執行同地址多鏈快篩續追後續金流"
        elif direction == "inbound_release":
            dir_zh = "自跨鏈橋合約轉入（疑似跨鏈入金）"
            action_hint = (
                f"資金可能源自 {entry.peer_network} 跨鏈轉入，建議搭配多鏈快篩複核上游來源"
            )
        else:
            dir_zh = "上下游關聯地址與跨鏈橋合約互動"
            action_hint = f"關聯節點涉及 {entry.peer_network} 跨鏈橋合約，供專責人員複核跨鏈斷點"

        alerts.append(
            BridgeInteractionAlert(
                bridge_address=entry.address,
                protocol_name=entry.protocol_name,
                contract_role=entry.contract_role,
                direction=direction,
                peer_network=entry.peer_network,
                peer_chain_id=entry.peer_chain_id,
                asset_symbol=safe_sym,
                total_amount=total_amt,
                amount_display=amt_disp,
                tx_count=len(txs),
                tx_hashes=tx_hashes,
                source_url=entry.source_url,
                summary_zh=(
                    f"檢出與官方公開跨鏈橋合約 {entry.protocol_name}（{entry.contract_role}）之"
                    f"{dir_zh}（共 {len(txs)} 筆，合計 {amt_disp}）；{action_hint}（公開合約清單提示，非自動認定）。"
                ),
            )
        )

    alerts.sort(key=lambda a: (-a.total_amount, a.protocol_name, a.bridge_address))
    return tuple(alerts)


def run_forensics_analysis(
    bundle: CaseBundle,
    *,
    thresholds: ForensicsThresholds | None = None,
    watchlist_entries: Sequence[WatchlistEntry] | None = None,
    bridge_entries: Sequence[BridgeContractEntry] | None = None,
) -> ForensicsAnalysis:
    """Run all deterministic forensic checks on ``bundle``."""
    active_thresholds = thresholds if thresholds is not None else load_forensics_thresholds()
    active_watchlist = (
        list(watchlist_entries) if watchlist_entries is not None else load_ofac_watchlist()
    )
    active_bridges = list(bridge_entries) if bridge_entries is not None else load_evm_bridges()

    dust_alerts, noisy_keys, noisy_hashes = detect_poisoning_and_dust(bundle, active_thresholds)
    inbound, outbound, hop2, clusters, coinjoins = analyze_flow_exposure_and_clusters(
        bundle, active_thresholds
    )
    chain_watchlist_count = sum(1 for e in active_watchlist if e.chain == bundle.chain.value)
    hits = match_sanctions_watchlist(bundle, active_watchlist)
    gas_alerts = detect_gas_fee_seeding(bundle, active_thresholds)
    active_chain_id = bundle.evm_chain_id or 1
    checked_bridges = (
        sum(1 for b in active_bridges if b.chain_id == active_chain_id)
        if bundle.chain == Chain.ETHEREUM
        else 0
    )
    bridge_alerts = detect_bridge_interactions(bundle, active_bridges)

    return ForensicsAnalysis(
        dust_poison_alerts=dust_alerts,
        noisy_tx_keys=noisy_keys,
        noisy_tx_hashes=noisy_hashes,
        inbound_shares=inbound,
        outbound_shares=outbound,
        downstream_2hop_shares=hop2,
        btc_clusters=clusters,
        suspected_coinjoins=coinjoins,
        watchlist_hits=hits,
        checked_watchlist_count=chain_watchlist_count,
        gas_seeding_alerts=gas_alerts,
        bridge_alerts=bridge_alerts,
        checked_bridge_count=checked_bridges,
    )
