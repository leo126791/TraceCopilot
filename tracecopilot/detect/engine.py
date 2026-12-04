"""Rule-engine runner producing deterministic findings and bounded risk score."""

from __future__ import annotations

from collections.abc import Sequence

from tracecopilot.config import RuleConfig
from tracecopilot.detect.base import Detector
from tracecopilot.detect.baseline_taint import BaselineSpikeTaintDetector
from tracecopilot.detect.behavior import BehavioralSignalsDetector
from tracecopilot.detect.forensics import WatchlistEntry
from tracecopilot.detect.fresh_wallet import FreshWalletThroughputDetector
from tracecopilot.detect.pass_through import PassThroughDetector
from tracecopilot.detect.peel_chain import PeelChainDetector
from tracecopilot.detect.rapid_aggregation import RapidAggregationDetector
from tracecopilot.detect.smurfing import SmurfingDetector
from tracecopilot.domain import CaseBundle, Finding

DEFAULT_DETECTORS: tuple[Detector, ...] = (
    SmurfingDetector(),
    PeelChainDetector(),
    RapidAggregationDetector(),
    PassThroughDetector(),
    FreshWalletThroughputDetector(),
    BaselineSpikeTaintDetector(),
    BehavioralSignalsDetector(),
)


def build_default_detectors(
    *,
    watchlist_entries: Sequence[WatchlistEntry] | None = None,
) -> tuple[Detector, ...]:
    """Build standard detector suite with optional custom watchlist entries injected."""
    if watchlist_entries is None:
        return DEFAULT_DETECTORS
    return (
        SmurfingDetector(),
        PeelChainDetector(),
        RapidAggregationDetector(),
        PassThroughDetector(),
        FreshWalletThroughputDetector(),
        BaselineSpikeTaintDetector(watchlist_entries=watchlist_entries),
        BehavioralSignalsDetector(),
    )


def run_detectors(
    bundle: CaseBundle,
    cfg: RuleConfig,
    detectors: Sequence[Detector] | None = None,
) -> tuple[list[Finding], int]:
    """Run all configured detectors deterministically and compute a capped risk score (0..100)."""
    active = DEFAULT_DETECTORS if detectors is None else detectors
    findings: list[Finding] = []
    for detector in active:
        findings.extend(detector.detect(bundle, cfg))
    raw_score = sum(f.score_contribution for f in findings)
    risk_score = max(0, min(100, raw_score))
    return findings, risk_score
