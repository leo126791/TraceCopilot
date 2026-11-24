"""Input sanitization and delimited prompt payload construction for on-chain data."""

from __future__ import annotations

import json
import re
import unicodedata

from tracecopilot.domain import BtcTransaction, CaseBundle, EvmTransfer, Finding

INVALID_ASSET_PLACEHOLDER = "<invalid-token-name>"
_SAFE_TOKEN_RE = re.compile(r"[A-Za-z0-9 ._\-]{1,32}")


def sanitize_token_text(raw: str) -> str:
    """Normalize and allowlist-check attacker-controlled token strings."""
    normalized = unicodedata.normalize("NFKC", raw)
    return normalized if _SAFE_TOKEN_RE.fullmatch(normalized) else INVALID_ASSET_PLACEHOLDER


def _serialize_transaction(tx: EvmTransfer | BtcTransaction) -> dict[str, object]:
    if isinstance(tx, EvmTransfer):
        return {
            "kind": "evm",
            "tx_hash": tx.tx_hash,
            "log_index": tx.log_index,
            "block_time_utc": tx.block_time.isoformat(),
            "from_addr": tx.from_addr,
            "to_addr": tx.to_addr,
            "asset_symbol": sanitize_token_text(tx.asset_symbol),
            "amount": str(tx.amount),
        }
    return {
        "kind": "btc",
        "tx_hash": tx.tx_hash,
        "confirmed": tx.confirmed,
        "block_time_utc": tx.block_time.isoformat() if tx.block_time is not None else None,
        "inputs": [
            {"index": leg.index, "address": leg.address, "value_sat": leg.value_sat}
            for leg in tx.inputs
        ],
        "outputs": [
            {"index": leg.index, "address": leg.address, "value_sat": leg.value_sat}
            for leg in tx.outputs
        ],
    }


_MAX_FINDING_REFS_IN_PROMPT = 8


def _serialize_finding(finding: Finding) -> dict[str, object]:
    return {
        "pattern": finding.pattern,
        "tx_hashes": list(finding.tx_hashes[:_MAX_FINDING_REFS_IN_PROMPT]),
        "tx_hash_total": len(finding.tx_hashes),
        "addresses": list(finding.addresses[:_MAX_FINDING_REFS_IN_PROMPT]),
        "address_total": len(finding.addresses),
        "params": dict(finding.params),
        "score_contribution": finding.score_contribution,
        "rule_version": finding.rule_version,
        "provisional": finding.provisional,
    }


def _select_transactions_for_llm(
    transactions: list[EvmTransfer | BtcTransaction],
    findings: list[Finding],
    max_input_items: int,
) -> tuple[list[EvmTransfer | BtcTransaction], bool]:
    if len(transactions) <= max_input_items:
        return list(transactions), False

    finding_hashes = {h.lower() for f in findings for h in f.tx_hashes}
    prioritized_indices: list[int] = []
    other_indices: list[int] = []
    for idx, tx in enumerate(transactions):
        if tx.tx_hash.lower() in finding_hashes:
            prioritized_indices.append(idx)
        else:
            other_indices.append(idx)

    chosen_indices = sorted((prioritized_indices + other_indices)[:max_input_items])
    return [transactions[i] for i in chosen_indices], True


def build_explanation_input(
    bundle: CaseBundle,
    findings: list[Finding],
    *,
    max_input_items: int,
) -> tuple[str, bool, int]:
    """Build sanitized, length-bounded, explicitly delimited user input for the LLM.

    Returns ``(user_prompt_text, truncated, included_transaction_count)``.
    """
    selected, truncated = _select_transactions_for_llm(
        list(bundle.transactions),
        findings,
        max_input_items,
    )

    payload = {
        "case_id": bundle.case_id,
        "chain": bundle.chain.value,
        "target_address": bundle.target_address,
        "coverage": {
            "requested": bundle.coverage.requested,
            "returned": bundle.coverage.returned,
            "complete": bundle.coverage.complete,
            "oldest_utc": (
                bundle.coverage.oldest.isoformat() if bundle.coverage.oldest is not None else None
            ),
            "newest_utc": (
                bundle.coverage.newest.isoformat() if bundle.coverage.newest is not None else None
            ),
            "truncated_for_llm": truncated,
            "included_for_llm": len(selected),
        },
        "rule_findings": [_serialize_finding(f) for f in findings],
        "transactions": [_serialize_transaction(tx) for tx in selected],
    }
    serialized = json.dumps(payload, ensure_ascii=False, separators=(",", ":"))
    user_text = (
        "請僅依據下列分隔線內之正規化鏈上資料與規則偵測摘要，產出繁體中文 JSON 解釋。\n"
        "<BEGIN_ONCHAIN_DATA>\n"
        f"{serialized}\n"
        "<END_ONCHAIN_DATA>\n"
    )
    return user_text, truncated, len(selected)
