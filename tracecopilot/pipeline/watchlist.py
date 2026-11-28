"""Offline watchlist storage (gitignored ``data/custom_watchlist.json``) and case forensics helper.

Strictly local and offline (see SKILL.md §4-B-9 & ADR-0009):
- Combines documented public OFAC SDN entries (``config/ofac_sdn.toml``) with optional
  analyst-imported local watchlist addresses in ``data/custom_watchlist.json``.
- Never contacts external servers or modifies ``domain/`` contracts.
"""

from __future__ import annotations

import json
import re
from datetime import UTC, datetime
from pathlib import Path

from tracecopilot.detect import (
    DEFAULT_FORENSICS_TOML,
    DEFAULT_OFAC_TOML,
    BehavioralRadarSummary,
    ForensicsAnalysis,
    WatchlistEntry,
    build_behavioral_radar_summary,
    load_forensics_thresholds,
    load_ofac_watchlist,
    normalize_watchlist_key,
    run_forensics_analysis,
)
from tracecopilot.domain import CaseBundle, Chain
from tracecopilot.ingest import InvalidAddressError, validate_address

WATCHLIST_FILENAME = "custom_watchlist.json"
_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]+")


def _clean_text(raw: str, max_len: int = 120) -> str:
    cleaned = _CONTROL_RE.sub(" ", raw).strip()
    return cleaned[:max_len]


def _watchlist_path(data_dir: Path) -> Path:
    return data_dir / WATCHLIST_FILENAME


def load_custom_watchlist(data_dir: Path) -> list[WatchlistEntry]:
    """Load local analyst-added watchlist entries from ``data/custom_watchlist.json``."""
    path = _watchlist_path(data_dir)
    if not path.is_file():
        return []
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        return []
    if not isinstance(raw, list):
        return []

    entries: list[WatchlistEntry] = []
    for item in raw:
        if not isinstance(item, dict):
            continue
        addr = str(item.get("address", "")).strip()
        chain = str(item.get("chain", "")).strip().lower()
        if not addr or chain not in {"ethereum", "bitcoin"}:
            continue
        candidate_addr = "0x" + addr[2:] if chain == "ethereum" and addr.startswith("0X") else addr
        try:
            canonical_addr = validate_address(Chain(chain), candidate_addr)
        except InvalidAddressError:
            continue
        entries.append(
            WatchlistEntry(
                address=canonical_addr,
                chain=chain,
                source_kind="local_custom",
                program=_clean_text(str(item.get("program", "LOCAL-WATCHLIST")), 48)
                or "LOCAL-WATCHLIST",
                designation=_clean_text(str(item.get("designation", "本機人工匯入觀察地址")), 120)
                or "本機人工匯入觀察地址",
                source_url="local://data/custom_watchlist.json",
                published_date=_clean_text(str(item.get("published_date", "")), 32),
            )
        )
    return entries


def _save_custom_watchlist(data_dir: Path, entries: list[WatchlistEntry]) -> None:
    data_dir.mkdir(parents=True, exist_ok=True)
    payload = [
        {
            "address": e.address,
            "chain": e.chain,
            "program": e.program,
            "designation": e.designation,
            "published_date": e.published_date,
        }
        for e in entries
    ]
    _watchlist_path(data_dir).write_text(
        json.dumps(payload, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )


def add_custom_watchlist_addresses(
    data_dir: Path,
    *,
    chain: Chain,
    raw_addresses_text: str,
    program: str = "LOCAL-WATCHLIST",
    designation: str = "本機人工匯入觀察地址（供專責人員複核）",
) -> int:
    """Add one or more newline/comma-separated addresses to the local custom watchlist."""
    tokens = [
        tok.strip()
        for line in raw_addresses_text.splitlines()
        for tok in line.split(",")
        if tok.strip()
    ]
    if not tokens:
        msg = "請至少輸入一個有效的鏈上地址。"
        raise ValueError(msg)

    existing = load_custom_watchlist(data_dir)
    by_key: dict[tuple[str, str], WatchlistEntry] = {
        (e.chain, normalize_watchlist_key(e.address)): e for e in existing
    }
    today_utc = datetime.now(UTC).strftime("%Y-%m-%d")
    clean_prog = _clean_text(program, 48) or "LOCAL-WATCHLIST"
    clean_desc = _clean_text(designation, 120) or "本機人工匯入觀察地址（供專責人員複核）"

    validated_addrs: list[str] = []
    for tok in tokens:
        candidate = "0x" + tok[2:] if chain == Chain.ETHEREUM and tok.startswith("0X") else tok
        try:
            validated_addrs.append(validate_address(chain, candidate))
        except InvalidAddressError as exc:
            msg = f"無效或不支援的 {chain.value} 主網地址格式：{tok!r}（僅支援合法 Ethereum 或 Bitcoin 主網地址）。"
            raise ValueError(msg) from exc

    added = 0
    chain_str = chain.value
    for norm_addr in validated_addrs:
        key = (chain_str, normalize_watchlist_key(norm_addr))
        if key not in by_key:
            added += 1
        by_key[key] = WatchlistEntry(
            address=norm_addr,
            chain=chain_str,
            source_kind="local_custom",
            program=clean_prog,
            designation=clean_desc,
            source_url="local://data/custom_watchlist.json",
            published_date=today_utc,
        )

    _save_custom_watchlist(data_dir, list(by_key.values()))
    return added


def delete_custom_watchlist_address(data_dir: Path, address: str) -> bool:
    """Delete an address from ``data/custom_watchlist.json`` if present."""
    target_key = normalize_watchlist_key(address)
    if not target_key:
        return False
    existing = load_custom_watchlist(data_dir)
    kept = [e for e in existing if normalize_watchlist_key(e.address) != target_key]
    if len(kept) == len(existing):
        return False
    _save_custom_watchlist(data_dir, kept)
    return True


def analyze_case_forensics(
    bundle: CaseBundle,
    *,
    data_dir: Path | None = None,
    forensics_toml: Path = DEFAULT_FORENSICS_TOML,
    ofac_toml: Path = DEFAULT_OFAC_TOML,
) -> ForensicsAnalysis:
    """Run deterministic forensics combining ``config/ofac_sdn.toml`` and local custom watchlist."""
    thresholds = load_forensics_thresholds(forensics_toml)
    entries = load_ofac_watchlist(ofac_toml)
    if data_dir is not None:
        entries.extend(load_custom_watchlist(data_dir))
    return run_forensics_analysis(bundle, thresholds=thresholds, watchlist_entries=entries)


def analyze_behavioral_radar(
    bundle: CaseBundle,
    *,
    data_dir: Path | None = None,
    ofac_toml: Path = DEFAULT_OFAC_TOML,
    max_taint_hops: int = 3,
) -> BehavioralRadarSummary:
    """Build dynamic wallet-age, 30-day baseline, and multi-hop taint summary for UI display."""
    entries = load_ofac_watchlist(ofac_toml)
    if data_dir is not None:
        entries.extend(load_custom_watchlist(data_dir))
    return build_behavioral_radar_summary(
        bundle,
        watchlist_entries=entries,
        max_taint_hops=max_taint_hops,
    )
