"""Rule-engine runner producing deterministic findings and bounded risk score."""

from __future__ import annotations

from collections.abc import Sequence

from tracecopilot.config import RuleConfig
from tracecopilot.detect.base import Detector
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
