"""Mature-library address validation for Ethereum (EIP-55) and Bitcoin (Base58/Bech32m)."""

from __future__ import annotations

import base58
import bech32m
from eth_utils.address import is_checksum_address, is_hex_address, to_checksum_address

from tracecopilot.domain import Chain
from tracecopilot.ingest.errors import InvalidAddressError

_BTC_MAINNET_BASE58_VERSIONS: frozenset[int] = frozenset({0x00, 0x05})
_BTC_BASE58_PAYLOAD_LEN = 21


def normalize_eth_address(address: str) -> str:
    """Validate an Ethereum address (including EIP-55 if mixed-case) and return lowercase."""
    candidate = address.strip()
    if not candidate or not is_hex_address(candidate):
        msg = f"Invalid Ethereum address format: {address!r}"
        raise InvalidAddressError(msg)
    hex_body = candidate[2:] if candidate.startswith(("0x", "0X")) else candidate
    is_mixed_case = hex_body != hex_body.lower() and hex_body != hex_body.upper()
    if is_mixed_case and not is_checksum_address(candidate):
        msg = f"Ethereum address failed EIP-55 checksum verification: {address!r}"
        raise InvalidAddressError(msg)
    return ("0x" + hex_body).lower()


def format_eth_checksum(address: str) -> str:
    """Validate and return the EIP-55 checksummed display form of an Ethereum address."""
    normalized = normalize_eth_address(address)
    return str(to_checksum_address(normalized))


def validate_btc_address(address: str) -> str:
    """Validate a Bitcoin mainnet address (P2PKH, P2SH, SegWit v0, Taproot v1)."""
    candidate = address.strip()
    if not candidate:
        msg = "Bitcoin address must not be empty."
        raise InvalidAddressError(msg)

    lower = candidate.lower()
    if lower.startswith("bc1"):
        try:
            decoded = bech32m.decode("bc", candidate)
        except (bech32m.DecodeError, bech32m.HrpDoesNotMatch, ValueError) as exc:
            msg = f"Invalid Bitcoin Bech32/Bech32m address: {address!r}"
            raise InvalidAddressError(msg) from exc
        witlen = len(decoded.witprog)
        valid_v0 = decoded.witver == 0 and witlen in {20, 32}
        valid_v1 = decoded.witver == 1 and witlen == 32
        if not (valid_v0 or valid_v1):
            msg = f"Unsupported Bitcoin SegWit witness version/length: {address!r}"
            raise InvalidAddressError(msg)
        return lower

    if lower.startswith(("tb1", "bcrt1")):
        msg = f"Non-mainnet Bitcoin Bech32 address is not supported: {address!r}"
        raise InvalidAddressError(msg)

    try:
        raw = base58.b58decode_check(candidate)
    except ValueError as exc:
        msg = f"Invalid Bitcoin Base58Check address: {address!r}"
        raise InvalidAddressError(msg) from exc

    if len(raw) != _BTC_BASE58_PAYLOAD_LEN or raw[0] not in _BTC_MAINNET_BASE58_VERSIONS:
        msg = f"Unsupported or non-mainnet Bitcoin Base58 address: {address!r}"
        raise InvalidAddressError(msg)
    return candidate


def validate_address(chain: Chain, address: str) -> str:
    """Validate and canonicalize an address for the target MVP chain."""
    if chain == Chain.ETHEREUM:
        return normalize_eth_address(address)
    return validate_btc_address(address)
