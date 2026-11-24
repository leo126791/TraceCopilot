"""Deterministic evidence grounding verifier for LLM explanations.

Pure deterministic verification against normalized ``CaseBundle`` data:
- Never calls an LLM and never imports ``tracecopilot.llm``.
- Never mutates or auto-repairs LLM outputs; non-verified items are flagged
  for human review.
- Enforces zero tolerance on amounts (``Decimal``) and timestamps (UTC).
"""

from __future__ import annotations

import re
from datetime import UTC, datetime
from decimal import Decimal, InvalidOperation

from tracecopilot.domain import (
    BtcTransaction,
    CaseBundle,
    Coverage,
    EvidenceCheck,
    EvidenceRef,
    EvmTransfer,
    GroundingReason,
    GroundingReport,
    GroundingVerdict,
    LLMExplanation,
    RedFlag,
    RedFlagGrounding,
)

_TX_HASH_RE = re.compile(r"(?<![0-9a-fA-F])(?:0[xX])?[0-9a-fA-F]{64}(?![0-9a-fA-F])")
_BTC_ASSET_SYMBOLS: frozenset[str] = frozenset({"BTC", "SAT", "SATS"})


def extract_tx_hashes(text: str) -> list[str]:
    """Extract unique 64-hex TxHash-like substrings (lowercased, order-preserving)."""
    seen: set[str] = set()
    hashes: list[str] = []
    for match in _TX_HASH_RE.finditer(text):
        normalized = match.group(0).lower()
        if normalized not in seen:
            seen.add(normalized)
            hashes.append(normalized)
    return hashes


def _find_unreferenced_hashes(text: str, known_hashes: set[str]) -> list[str]:
    return [h for h in extract_tx_hashes(text) if h not in known_hashes]


def _parse_decimal(raw: str) -> Decimal | None:
    try:
        parsed = Decimal(raw.strip())
    except InvalidOperation:
        return None
    return parsed if parsed.is_finite() else None


def _parse_aware_utc(raw: str) -> datetime | None:
    try:
        parsed = datetime.fromisoformat(raw.strip())
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return None
    return parsed.astimezone(UTC)


def _is_out_of_scope(block_time: datetime | None, coverage: Coverage) -> bool:
    if block_time is None:
        return False
    tx_utc = block_time.astimezone(UTC)
    if coverage.oldest is not None and tx_utc < coverage.oldest.astimezone(UTC):
        return True
    return coverage.newest is not None and tx_utc > coverage.newest.astimezone(UTC)


def _evaluate_evm_transfer(
    ev: EvidenceRef,
    tx: EvmTransfer,
    coverage: Coverage,
) -> tuple[GroundingVerdict, list[GroundingReason]]:
    reasons: list[GroundingReason] = []

    address_ok = True
    if ev.from_addr is not None and ev.from_addr.strip().lower() != tx.from_addr.lower():
        address_ok = False
    if ev.to_addr is not None and (
        tx.to_addr is None or ev.to_addr.strip().lower() != tx.to_addr.lower()
    ):
        address_ok = False
    if not address_ok:
        reasons.append("address_mismatch")

    if ev.amount is not None:
        parsed_amount = _parse_decimal(ev.amount)
        if parsed_amount is None or parsed_amount != tx.amount:
            reasons.append("amount_mismatch")

    if ev.time_utc is not None:
        parsed_time = _parse_aware_utc(ev.time_utc)
        if parsed_time is None or parsed_time != tx.block_time.astimezone(UTC):
            reasons.append("time_mismatch")

    out_of_scope = _is_out_of_scope(tx.block_time, coverage)
    if out_of_scope:
        reasons.append("out_of_scope")

    if any(r != "out_of_scope" for r in reasons):
        return "unsupported", reasons
    if out_of_scope:
        return "out_of_scope", reasons
    return "verified", []


def _check_evm_evidence(
    ev: EvidenceRef,
    transfers: list[EvmTransfer],
    coverage: Coverage,
) -> EvidenceCheck:
    candidates = transfers
    if ev.log_index is not None:
        candidates = [t for t in candidates if t.log_index == ev.log_index]
    if ev.asset_symbol is not None:
        norm_symbol = ev.asset_symbol.strip().lower()
        candidates = [t for t in candidates if t.asset_symbol.lower() == norm_symbol]

    if not candidates:
        return EvidenceCheck(
            evidence=ev,
            verdict="unsupported",
            reasons=["transfer_not_found"],
        )

    evaluated = [_evaluate_evm_transfer(ev, tx, coverage) for tx in candidates]
    # Prefer verified > out_of_scope > unsupported with fewest mismatch reasons.
    verdict_rank = {"verified": 0, "out_of_scope": 1, "unsupported": 2}
    best_verdict, best_reasons = min(
        evaluated,
        key=lambda item: (verdict_rank[item[0]], len(item[1])),
    )
    return EvidenceCheck(evidence=ev, verdict=best_verdict, reasons=best_reasons)


def _check_btc_evidence(
    ev: EvidenceRef,
    tx: BtcTransaction,
    coverage: Coverage,
) -> EvidenceCheck:
    if ev.log_index is not None:
        return EvidenceCheck(
            evidence=ev,
            verdict="unsupported",
            reasons=["transfer_not_found"],
        )
    if ev.asset_symbol is not None and ev.asset_symbol.strip().upper() not in _BTC_ASSET_SYMBOLS:
        return EvidenceCheck(
            evidence=ev,
            verdict="unsupported",
            reasons=["transfer_not_found"],
        )

    reasons: list[GroundingReason] = []
    matched_inputs = tx.inputs
    matched_outputs = tx.outputs
    address_ok = True

    if ev.from_addr is not None:
        norm_from = ev.from_addr.strip().lower()
        matched_inputs = [
            leg for leg in tx.inputs if leg.address is not None and leg.address.lower() == norm_from
        ]
        if not matched_inputs:
            address_ok = False

    if ev.to_addr is not None:
        norm_to = ev.to_addr.strip().lower()
        matched_outputs = [
            leg for leg in tx.outputs if leg.address is not None and leg.address.lower() == norm_to
        ]
        if not matched_outputs:
            address_ok = False

    if not address_ok:
        reasons.append("address_mismatch")

    if ev.amount is not None:
        parsed_amount = _parse_decimal(ev.amount)
        if ev.from_addr is not None and ev.to_addr is not None:
            candidate_legs = [*matched_outputs, *matched_inputs]
        elif ev.from_addr is not None:
            candidate_legs = matched_inputs
        elif ev.to_addr is not None:
            candidate_legs = matched_outputs
        else:
            candidate_legs = [*tx.inputs, *tx.outputs]

        if parsed_amount is None or not any(
            Decimal(leg.value_sat) == parsed_amount for leg in candidate_legs
        ):
            reasons.append("amount_mismatch")

    if ev.time_utc is not None:
        parsed_time = _parse_aware_utc(ev.time_utc)
        if (
            tx.block_time is None
            or parsed_time is None
            or parsed_time != tx.block_time.astimezone(UTC)
        ):
            reasons.append("time_mismatch")

    out_of_scope = _is_out_of_scope(tx.block_time, coverage)
    if out_of_scope:
        reasons.append("out_of_scope")

    if any(r != "out_of_scope" for r in reasons):
        return EvidenceCheck(evidence=ev, verdict="unsupported", reasons=reasons)
    if out_of_scope:
        return EvidenceCheck(evidence=ev, verdict="out_of_scope", reasons=reasons)
    return EvidenceCheck(evidence=ev, verdict="verified", reasons=[])


def _check_evidence(
    ev: EvidenceRef,
    evm_by_hash: dict[str, list[EvmTransfer]],
    btc_by_hash: dict[str, BtcTransaction],
    coverage: Coverage,
) -> EvidenceCheck:
    norm_hash = ev.tx_hash.strip().lower()
    if norm_hash in evm_by_hash:
        return _check_evm_evidence(ev, evm_by_hash[norm_hash], coverage)
    if norm_hash in btc_by_hash:
        return _check_btc_evidence(ev, btc_by_hash[norm_hash], coverage)
    return EvidenceCheck(
        evidence=ev,
        verdict="unsupported",
        reasons=["tx_hash_not_in_data"],
    )


def _verify_red_flag(
    index: int,
    red_flag: RedFlag,
    evm_by_hash: dict[str, list[EvmTransfer]],
    btc_by_hash: dict[str, BtcTransaction],
    known_hashes: set[str],
    coverage: Coverage,
) -> RedFlagGrounding:
    checks = [_check_evidence(ev, evm_by_hash, btc_by_hash, coverage) for ev in red_flag.evidence]
    unreferenced = _find_unreferenced_hashes(red_flag.explanation_zh, known_hashes)

    if unreferenced or any(c.verdict == "unsupported" for c in checks):
        verdict: GroundingVerdict = "unsupported"
    elif any(c.verdict == "out_of_scope" for c in checks):
        verdict = "out_of_scope"
    else:
        verdict = "verified"

    return RedFlagGrounding(
        red_flag_index=index,
        pattern=red_flag.pattern,
        verdict=verdict,
        needs_human_review=verdict != "verified",
        evidence_checks=checks,
        unreferenced_hashes=unreferenced,
    )


def _build_review_items(
    summary_unreferenced: list[str],
    red_flag_results: list[RedFlagGrounding],
) -> list[str]:
    items: list[str] = []
    if summary_unreferenced:
        hashes_str = ", ".join(summary_unreferenced)
        items.append(f"案件摘要出現資料中不存在之交易雜湊（待人工複核）：{hashes_str}")

    for rf in red_flag_results:
        if not rf.needs_human_review:
            continue
        details: list[str] = []
        if rf.unreferenced_hashes:
            details.append("敘述含未佐證雜湊：" + ", ".join(rf.unreferenced_hashes))
        failed_reasons = sorted(
            {reason for chk in rf.evidence_checks for reason in chk.reasons},
        )
        if failed_reasons:
            details.append("證據核對項目：" + ", ".join(failed_reasons))
        detail_text = "；".join(details)
        items.append(
            f"紅旗 #{rf.red_flag_index + 1}（{rf.pattern}）狀態為 {rf.verdict}（待人工複核）：{detail_text}"
        )
    return items


def verify_explanation(bundle: CaseBundle, explanation: LLMExplanation) -> GroundingReport:
    """Deterministically verify every evidence ref and hash in an ``LLMExplanation``."""
    evm_by_hash: dict[str, list[EvmTransfer]] = {}
    btc_by_hash: dict[str, BtcTransaction] = {}

    for tx in bundle.transactions:
        norm_hash = tx.tx_hash.lower()
        if isinstance(tx, EvmTransfer):
            evm_by_hash.setdefault(norm_hash, []).append(tx)
        else:
            btc_by_hash[norm_hash] = tx

    known_hashes: set[str] = set(evm_by_hash) | set(btc_by_hash)
    summary_unreferenced = _find_unreferenced_hashes(explanation.case_summary_zh, known_hashes)
    summary_verdict: GroundingVerdict = "unsupported" if summary_unreferenced else "verified"

    red_flag_results = [
        _verify_red_flag(idx, rf, evm_by_hash, btc_by_hash, known_hashes, bundle.coverage)
        for idx, rf in enumerate(explanation.red_flags)
    ]

    all_verified = summary_verdict == "verified" and all(
        rf.verdict == "verified" for rf in red_flag_results
    )
    review_items = _build_review_items(summary_unreferenced, red_flag_results)

    return GroundingReport(
        case_id=bundle.case_id,
        summary_verdict=summary_verdict,
        summary_unreferenced_hashes=summary_unreferenced,
        red_flag_results=red_flag_results,
        all_verified=all_verified,
        review_items=review_items,
    )


def verify_evidence_claim(
    bundle: CaseBundle,
    text: str,
    evidence: list[EvidenceRef],
) -> tuple[GroundingVerdict, list[EvidenceCheck], list[str]]:
    """Deterministically verify an arbitrary LLM text claim and its ``EvidenceRef`` list.

    Enforces exact same zero-tolerance rules as ``verify_explanation``:
    - Every ``EvidenceRef`` must match ``bundle.transactions`` on hash, log/asset, addresses,
      exact ``Decimal`` amount, and UTC timestamp.
    - Every 64-hex TxHash appearing in ``text`` must exist in ``bundle.transactions``.
    """
    evm_by_hash: dict[str, list[EvmTransfer]] = {}
    btc_by_hash: dict[str, BtcTransaction] = {}
    for tx in bundle.transactions:
        norm_hash = tx.tx_hash.lower()
        if isinstance(tx, EvmTransfer):
            evm_by_hash.setdefault(norm_hash, []).append(tx)
        else:
            btc_by_hash[norm_hash] = tx

    known_hashes: set[str] = set(evm_by_hash) | set(btc_by_hash)
    checks = [_check_evidence(ev, evm_by_hash, btc_by_hash, bundle.coverage) for ev in evidence]
    unreferenced = _find_unreferenced_hashes(text, known_hashes)

    if unreferenced or any(c.verdict == "unsupported" for c in checks):
        return "unsupported", checks, unreferenced
    if any(c.verdict == "out_of_scope" for c in checks):
        return "out_of_scope", checks, unreferenced
    return "verified", checks, []
