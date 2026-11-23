"""Deterministic suspicious-pattern detection rules."""

from tracecopilot.detect.base import Detector
from tracecopilot.detect.engine import DEFAULT_DETECTORS, run_detectors
from tracecopilot.detect.pass_through import PassThroughDetector
from tracecopilot.detect.peel_chain import PeelChainDetector
from tracecopilot.detect.rapid_aggregation import RapidAggregationDetector
from tracecopilot.detect.smurfing import SmurfingDetector

__all__ = [
    "DEFAULT_DETECTORS",
    "Detector",
    "PassThroughDetector",
    "PeelChainDetector",
    "RapidAggregationDetector",
    "SmurfingDetector",
    "run_detectors",
]
