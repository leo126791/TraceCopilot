"""Deterministic synthetic golden test case generator for TraceCopilot detection rules.

Uses a fixed seed and synthetic addresses/hashes only (never real cases or victim data).
Run:
    uv run python tests/golden/generate.py
"""

from __future__ import annotations

import json
import random
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from pathlib import Path

from tracecopilot.config import load_rule_config
from tracecopilot.detect import run_detectors
from tracecopilot.domain import (
    BtcLeg,
    BtcTransaction,
    CaseBundle,
    Chain,
    Coverage,
    EvmTransfer,
    Provenance,
)

REPO_ROOT = Path(__file__).resolve().parents[2]
CASES_DIR = Path(__file__).resolve().parent / "cases"
SEED = 20261114
BASE_TIME = datetime(2026, 11, 14, 12, 0, 0, tzinfo=UTC)
USDT_CONTRACT = "0xdac17f958d2ee523a2206206994597c13d831ec7"


class _SyntheticFactory:
    def __init__(self, seed: int) -> None:
        self._rng = random.Random(seed)  # noqa: S311  # deterministic synthetic test fixture generator

    def eth_addr(self) -> str:
        return "0x" + self._rng.randbytes(20).hex()

    def eth_hash(self) -> str:
        return "0x" + self._rng.randbytes(32).hex()

    def btc_hash(self) -> str:
        return self._rng.randbytes(32).hex()

    def btc_addr(self, label: str) -> str:
        suffix = self._rng.randbytes(6).hex()
        return f"bc1q{label}{suffix}"


def _prov(source_api: str) -> Provenance:
    return Provenance(source_api=source_api, fetched_at=BASE_TIME, raw_ref="synthetic:golden")


def _evm_tx(
    factory: _SyntheticFactory,
    *,
    from_addr: str,
    to_addr: str,
    amount: str,
    offset: timedelta,
    log_index: int = 0,
) -> EvmTransfer:
    dec = Decimal(amount)
    raw = str(int(dec * Decimal(1_000_000)))
    return EvmTransfer(
        tx_hash=factory.eth_hash(),
        log_index=log_index,
        block_time=BASE_TIME + offset,
        from_addr=from_addr,
        to_addr=to_addr,
        asset_symbol="USDT",
        asset_contract=USDT_CONTRACT,
        decimals=6,
        amount_raw=raw,
        amount=dec,
        provenance=_prov("etherscan_v2:tokentx"),
    )


def _bundle_eth(
    case_id: str,
    target: str,
    transfers: list[EvmTransfer],
    *,
    complete: bool = True,
    notes: list[str] | None = None,
) -> CaseBundle:
    times = [t.block_time for t in transfers]
    return CaseBundle(
        case_id=case_id,
        chain=Chain.ETHEREUM,
        target_address=target,
        transactions=list(transfers),
        coverage=Coverage(
            requested=50,
            returned=len(transfers),
            complete=complete,
            oldest=min(times) if times else None,
            newest=max(times) if times else None,
            notes=notes or [],
        ),
    )


def build_golden_bundles() -> dict[str, CaseBundle]:
    """Generate all deterministic synthetic golden CaseBundles."""
    factory = _SyntheticFactory(SEED)
    cases: dict[str, CaseBundle] = {}

    # 1. Typical smurfing hit
    target1 = factory.eth_addr()
    cases["evm_smurfing_hit"] = _bundle_eth(
        "golden-evm-smurfing-hit",
        target1,
        [
            _evm_tx(
                factory,
                from_addr=target1,
                to_addr=factory.eth_addr(),
                amount="250",
                offset=timedelta(minutes=i * 10),
                log_index=i,
            )
            for i in range(5)
        ],
    )

    # 2. Threshold boundary miss (smurfing: 60m + 1s span)
    target2 = factory.eth_addr()
    cases["evm_smurfing_boundary_miss"] = _bundle_eth(
        "golden-evm-smurfing-boundary-miss",
        target2,
        [
            _evm_tx(
                factory,
                from_addr=target2,
                to_addr=factory.eth_addr(),
                amount="50",
                offset=offset,
                log_index=i,
            )
            for i, offset in enumerate(
                [
                    timedelta(seconds=0),
                    timedelta(minutes=20),
                    timedelta(minutes=40),
                    timedelta(minutes=60, seconds=1),
                ]
            )
        ],
    )

    # 3. Typical rapid aggregation hit
    target3 = factory.eth_addr()
    cases["evm_rapid_aggregation_hit"] = _bundle_eth(
        "golden-evm-rapid-aggregation-hit",
        target3,
        [
            _evm_tx(
                factory,
                from_addr=factory.eth_addr(),
                to_addr=target3,
                amount="300",
                offset=timedelta(minutes=i * 8),
                log_index=i,
            )
            for i in range(4)
        ],
    )

    # 4. Exact threshold boundary hit (pass-through: 80% ratio at exact 30m00s)
    target4 = factory.eth_addr()
    cases["evm_pass_through_boundary_hit"] = _bundle_eth(
        "golden-evm-pass-through-boundary-hit",
        target4,
        [
            _evm_tx(
                factory,
                from_addr=factory.eth_addr(),
                to_addr=target4,
                amount="1000",
                offset=timedelta(minutes=0),
                log_index=0,
            ),
            _evm_tx(
                factory,
                from_addr=target4,
                to_addr=factory.eth_addr(),
                amount="800",
                offset=timedelta(minutes=30),
                log_index=1,
            ),
        ],
    )

    # 5. Typical EVM 3-hop peel chain hit
    hop0 = factory.eth_addr()
    hop1 = factory.eth_addr()
    hop2 = factory.eth_addr()
    hop3 = factory.eth_addr()
    cases["evm_peel_chain_hit"] = _bundle_eth(
        "golden-evm-peel-chain-hit",
        hop0,
        [
            _evm_tx(
                factory,
                from_addr=hop0,
                to_addr=hop1,
                amount="1000",
                offset=timedelta(minutes=0),
                log_index=0,
            ),
            _evm_tx(
                factory,
                from_addr=hop1,
                to_addr=hop2,
                amount="900",
                offset=timedelta(minutes=15),
                log_index=1,
            ),
            _evm_tx(
                factory,
                from_addr=hop2,
                to_addr=hop3,
                amount="810",
                offset=timedelta(minutes=30),
                log_index=2,
            ),
        ],
    )

    # 6. Normal wallet (no findings expected)
    target6 = factory.eth_addr()
    cases["evm_normal_wallet"] = _bundle_eth(
        "golden-evm-normal-wallet",
        target6,
        [
            _evm_tx(
                factory,
                from_addr=factory.eth_addr(),
                to_addr=target6,
                amount="120",
                offset=timedelta(days=0),
                log_index=0,
            ),
            _evm_tx(
                factory,
                from_addr=target6,
                to_addr=factory.eth_addr(),
                amount="40",
                offset=timedelta(days=3),
                log_index=1,
            ),
        ],
    )

    # 7. Incomplete coverage bundle (complete=False)
    target7 = factory.eth_addr()
    cases["evm_incomplete_coverage"] = _bundle_eth(
        "golden-evm-incomplete-coverage",
        target7,
        [
            _evm_tx(
                factory,
                from_addr=target7,
                to_addr=factory.eth_addr(),
                amount="50",
                offset=timedelta(minutes=i * 5),
                log_index=i,
            )
            for i in range(4)
        ],
        complete=False,
        notes=["truncated at page limit"],
    )

    # 8. BTC multi-input / multi-output 3-hop peel chain + unconfirmed tx
    btc_target = factory.btc_addr("target")
    btc_hop1 = factory.btc_addr("hop1")
    btc_hop2 = factory.btc_addr("hop2")
    btc_hop3 = factory.btc_addr("hop3")
    btc_txs = [
        BtcTransaction(
            tx_hash=factory.btc_hash(),
            confirmed=True,
            block_time=BASE_TIME,
            inputs=[
                BtcLeg(index=0, address=btc_target, value_sat=600_000),
                BtcLeg(index=1, address=factory.btc_addr("coinput"), value_sat=400_000),
            ],
            outputs=[
                BtcLeg(index=0, address=factory.btc_addr("peel1"), value_sat=100_000),
                BtcLeg(index=1, address=btc_hop1, value_sat=895_000),
            ],
            provenance=_prov("blockstream_esplora:address_txs"),
        ),
        BtcTransaction(
            tx_hash=factory.btc_hash(),
            confirmed=True,
            block_time=BASE_TIME + timedelta(minutes=25),
            inputs=[BtcLeg(index=0, address=btc_hop1, value_sat=895_000)],
            outputs=[
                BtcLeg(index=0, address=factory.btc_addr("peel2"), value_sat=90_000),
                BtcLeg(index=1, address=btc_hop2, value_sat=800_000),
            ],
            provenance=_prov("blockstream_esplora:address_txs"),
        ),
        BtcTransaction(
            tx_hash=factory.btc_hash(),
            confirmed=True,
            block_time=BASE_TIME + timedelta(minutes=50),
            inputs=[BtcLeg(index=0, address=btc_hop2, value_sat=800_000)],
            outputs=[
                BtcLeg(index=0, address=factory.btc_addr("peel3"), value_sat=80_000),
                BtcLeg(index=1, address=btc_hop3, value_sat=715_000),
            ],
            provenance=_prov("blockstream_esplora:address_txs"),
        ),
        BtcTransaction(
            tx_hash=factory.btc_hash(),
            confirmed=False,
            block_time=None,
            inputs=[BtcLeg(index=0, address=btc_hop3, value_sat=715_000)],
            outputs=[BtcLeg(index=0, address=factory.btc_addr("mempool"), value_sat=710_000)],
            provenance=_prov("blockstream_esplora:address_txs"),
        ),
    ]
    cases["btc_multi_io_peel_chain"] = CaseBundle(
        case_id="golden-btc-multi-io-peel-chain",
        chain=Chain.BITCOIN,
        target_address=btc_target,
        transactions=btc_txs,
        coverage=Coverage(
            requested=25,
            returned=len(btc_txs),
            complete=True,
            oldest=BASE_TIME,
            newest=BASE_TIME + timedelta(minutes=50),
            notes=["includes 1 unconfirmed mempool transaction without block_time"],
        ),
    )

    return cases


def main() -> int:
    rules_cfg = load_rule_config(REPO_ROOT / "config" / "rules.toml")
    bundles = build_golden_bundles()
    CASES_DIR.mkdir(parents=True, exist_ok=True)
    for case_name, bundle in sorted(bundles.items()):
        case_dir = CASES_DIR / case_name
        case_dir.mkdir(parents=True, exist_ok=True)
        (case_dir / "bundle.json").write_text(
            bundle.model_dump_json(indent=2) + "\n",
            encoding="utf-8",
        )
        findings, risk_score = run_detectors(bundle, rules_cfg)
        expected_payload = {
            "risk_score": risk_score,
            "findings": [f.model_dump(mode="json") for f in findings],
        }
        (case_dir / "expected_findings.json").write_text(
            json.dumps(expected_payload, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )
    print(f"Generated {len(bundles)} golden cases in {CASES_DIR.relative_to(REPO_ROOT)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
