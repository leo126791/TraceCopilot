"""Shared Detector protocol and pure helper utilities for detection rules."""

from __future__ import annotations

from collections.abc import Iterable
from decimal import Decimal
from typing import Protocol

from tracecopilot.config import RuleConfig, RuleEntry
from tracecopilot.domain import CaseBundle, EvmTransfer, Finding


class Detector(Protocol):
    """Pure deterministic suspicious-pattern detector interface."""

    name: str
    version: str

    def detect(self, bundle: CaseBundle, cfg: RuleConfig) -> list[Finding]: ...


def get_enabled_rule(cfg: RuleConfig, name: str) -> RuleEntry | None:
    """Return the configured ``RuleEntry`` if present and enabled, else ``None``."""
    entry = cfg.rules.get(name)
    if entry is None or not entry.enabled:
        return None
    return entry


def param_int(entry: RuleEntry, key: str, default: int) -> int:
    """Read an integer rule parameter from ``RuleEntry.params``."""
    val = entry.params.get(key, default)
    if isinstance(val, bool) or not isinstance(val, int):
        msg = f"Rule parameter {key!r} must be an integer."
        raise ValueError(msg)
    return val


def param_decimal(entry: RuleEntry, key: str, default: str) -> Decimal:
    """Read a decimal-string rule parameter from ``RuleEntry.params`` (never float)."""
    val = entry.params.get(key, default)
    if isinstance(val, bool) or not isinstance(val, (str, int)):
        msg = f"Rule parameter {key!r} must be a decimal string or integer."
        raise ValueError(msg)
    return Decimal(str(val))


def format_decimal(value: Decimal) -> str:
    """Format a ``Decimal`` without trailing fractional zeros or scientific notation."""
    if value == 0:
        return "0"
    formatted = format(value.normalize(), "f")
    if "." in formatted:
        formatted = formatted.rstrip("0").rstrip(".")
    return formatted


def dedupe_preserve_order(items: Iterable[str]) -> list[str]:
    """Deduplicate strings while preserving first-seen order."""
    seen: set[str] = set()
    out: list[str] = []
    for item in items:
        if item not in seen:
            seen.add(item)
            out.append(item)
    return out


def evm_asset_key(tx: EvmTransfer) -> tuple[str, str]:
    """Group EVM transfers by normalized (symbol, contract) pair."""
    return (tx.asset_symbol.upper(), (tx.asset_contract or "").lower())
